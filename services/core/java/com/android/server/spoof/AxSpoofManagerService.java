/*
 * Copyright (C) 2025-2026 AxionOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.server.spoof;

import android.app.ActivityManager;
import android.content.ContentResolver;
import android.content.Context;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.Process;
import android.os.Binder;
import android.os.UserHandle;
import android.provider.Settings;
import android.security.trickystore.TrickyStoreService;
import android.text.TextUtils;
import android.util.Slog;

import com.android.internal.os.BackgroundThread;
import com.android.server.SystemService;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class AxSpoofManagerService extends SystemService {
    private static final String TAG = "AxSpoofManager";

    private static final String VENDING_PACKAGE = "com.android.vending";
    private static final String DROIDGUARD_PROCESS = "com.google.android.gms.unstable";
    private static final String PHOTOS_PACKAGE = "com.google.android.apps.photos";

    private static final String[] WATCHED_KEYS = {
            Settings.Secure.SPOOF_PIF_CONFIG,
            Settings.Secure.SPOOF_PIF_PHOTOS,
            Settings.Secure.SPOOF_GAMEPROPS_CONFIG,
            Settings.Secure.SPOOF_TRICKYSTORE_TARGET,
            Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX,
            Settings.Secure.SPOOF_TRICKYSTORE_PATCH,
    };

    private final ContentResolver mResolver;
    private final Map<String, String> mCache = new ConcurrentHashMap<>();
    private final AxSpoofManagerInternal mLocalService = new LocalService();

    private ContentObserver mObserver;
    private volatile boolean mReady;
    private volatile int mUserId = UserHandle.USER_SYSTEM;

    public AxSpoofManagerService(Context context) {
        super(context);
        mResolver = context.getContentResolver();
    }

    @Override
    public void onStart() {
        publishLocalService(AxSpoofManagerInternal.class, mLocalService);
    }

    @Override
    public void onBootPhase(int phase) {
        if (phase == PHASE_ACTIVITY_MANAGER_READY) {
            systemReady();
        }
    }

    @Override
    public void onUserSwitching(TargetUser from, TargetUser to) {
        final int userId = to.getUserIdentifier();
        BackgroundThread.getHandler().post(() -> {
            mUserId = userId;
            refreshAll();
            maybeSeedDefaultTrickyStoreTargets();
            Slog.i(TAG, "Spoof config reloaded for user " + userId);
            restartPifTargets();
            restartPhotos();
        });
    }

    private void systemReady() {
        if (mReady) {
            return;
        }
        mUserId = ActivityManager.getCurrentUser();
        refreshAll();
        maybeSeedDefaultTrickyStoreTargets();
        registerObserver();
        mReady = true;
        Slog.i(TAG, "AxSpoofManager ready");
    }

    private void registerObserver() {
        if (mObserver != null) {
            return;
        }
        mObserver = new ContentObserver(BackgroundThread.getHandler()) {
            @Override
            public void onChange(boolean selfChange, Uri uri, int userId) {
                if (uri == null) {
                    return;
                }
                if (userId != UserHandle.USER_ALL && userId != mUserId) {
                    return;
                }
                String key = uri.getLastPathSegment();
                if (key == null) {
                    return;
                }
                refreshKey(key);
                Slog.i(TAG, "Spoof config refreshed: " + key);
                if (Settings.Secure.SPOOF_PIF_CONFIG.equals(key)) {
                    restartPifTargets();
                } else if (Settings.Secure.SPOOF_PIF_PHOTOS.equals(key)) {
                    restartPhotos();
                } else if (Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX.equals(key)) {
                    maybeSeedDefaultTrickyStoreTargets();
                    restartTrickyStoreTargets();
                } else if (Settings.Secure.SPOOF_TRICKYSTORE_TARGET.equals(key)) {
                    restartTrickyStoreTargets();
                }
            }
        };
        for (String key : WATCHED_KEYS) {
            mResolver.registerContentObserver(
                    Settings.Secure.getUriFor(key), false, mObserver, UserHandle.USER_ALL);
        }
    }

    private void refreshAll() {
        for (String key : WATCHED_KEYS) {
            refreshKey(key);
        }
    }

    private void refreshKey(String key) {
        String value = readSetting(key);
        if (value == null) {
            mCache.remove(key);
        } else {
            mCache.put(key, value);
        }
    }

    private String getCached(String key) {
        return mReady ? mCache.get(key) : readSetting(key);
    }

    private String readSetting(String key) {
        final int userId = mReady ? mUserId : UserHandle.USER_CURRENT;
        return Settings.Secure.getStringForUser(mResolver, key, userId);
    }

    /**
     * Seeds the default TrickyStore targets when a keybox is present and the target
     * setting has never been configured. An explicitly empty value is respected.
     */
    private void maybeSeedDefaultTrickyStoreTargets() {
        final String keybox = mReady
                ? getCached(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX)
                : readSetting(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX);
        if (TextUtils.isEmpty(keybox)) {
            return;
        }
        final String current = mReady
                ? getCached(Settings.Secure.SPOOF_TRICKYSTORE_TARGET)
                : readSetting(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        if (current != null) {
            return;
        }
        final boolean written = Settings.Secure.putStringForUser(mResolver,
                Settings.Secure.SPOOF_TRICKYSTORE_TARGET,
                TrickyStoreService.DEFAULT_TARGET_LIST, mUserId);
        if (!written) {
            Slog.w(TAG, "Failed to seed default TrickyStore targets");
            return;
        }
        refreshKey(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        Slog.i(TAG, "Seeded default TrickyStore targets");
    }

    /** Restarts apps that consume the TrickyStore keybox/target configuration. */
    private void restartTrickyStoreTargets() {
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) {
                return;
            }
            am.forceStopPackageAsUser(VENDING_PACKAGE, mUserId);
            am.forceStopPackageAsUser("com.google.android.gms", mUserId);
            killProcesses(am, DROIDGUARD_PROCESS, false);
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart TrickyStore targets", t);
        }
    }

    /** Restarts DroidGuard and Play Store so they pick up a new PIF config. */
    private void restartPifTargets() {
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) {
                return;
            }
            am.forceStopPackageAsUser(VENDING_PACKAGE, mUserId);
            killProcesses(am, DROIDGUARD_PROCESS, false);
            killProcesses(am, VENDING_PACKAGE, false);
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart PIF target processes", t);
        }
    }

    /** Restarts Google Photos so it picks up a new Photos spoofing state. */
    private void restartPhotos() {
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) {
                return;
            }
            killProcesses(am, PHOTOS_PACKAGE, true);
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart Photos", t);
        }
    }

    /**
     * Kills processes of the current user whose name equals {@code name} or, when
     * {@code includeSubProcesses} is set, starts with {@code name + ":"}.
     */
    private void killProcesses(ActivityManager am, String name, boolean includeSubProcesses) {
        List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
        if (procs == null) {
            return;
        }
        for (ActivityManager.RunningAppProcessInfo proc : procs) {
            if (proc.processName == null) {
                continue;
            }
            boolean matches = name.equals(proc.processName)
                    || (includeSubProcesses && proc.processName.startsWith(name + ":"));
            if (!matches || UserHandle.getUserId(proc.uid) != mUserId) {
                continue;
            }
            Slog.i(TAG, "Killing spoof target process " + proc.processName
                    + " (pid=" + proc.pid + ")");
            Process.killProcess(proc.pid);
        }
    }

    private boolean canReadTrickyStoreKeybox() {
        int uid = Binder.getCallingUid();
        if (uid == android.os.Process.SYSTEM_UID || uid == android.os.Process.ROOT_UID) return true;
        if (UserHandle.getUserId(uid) != mUserId) return false;
        String[] packages = getContext().getPackageManager().getPackagesForUid(uid);
        if (packages == null) return false;
        for (String pkg : packages) {
            if (TrickyStoreService.XPOSED_PACKAGES.contains(pkg)) {
                return false;
            }
        }
        String targets = getCached(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        if (targets == null) {
            Slog.i(TAG, "TrickyStore keybox denied: target list not configured (uid=" + uid + ")");
            return false;
        }
        boolean allowed = false;
        try {
            if (targets.trim().startsWith("[")) {
                JSONArray entries = new JSONArray(targets);
                for (int i = 0; i < entries.length(); i++) {
                    JSONObject entry = entries.getJSONObject(i);
                    for (String pkg : packages) {
                        if (pkg.equals(entry.optString("package"))) {
                            if ("SKIP".equalsIgnoreCase(entry.optString("mode"))) return false;
                            allowed = true;
                        }
                    }
                }
            } else {
                for (String raw : targets.split("\n")) {
                    String target = raw.trim();
                    if (target.isEmpty() || target.startsWith("#")) continue;
                    boolean skipped = target.endsWith("-");
                    if (skipped || target.endsWith("!") || target.endsWith("?")) {
                        target = target.substring(0, target.length() - 1).trim();
                    }
                    for (String pkg : packages) {
                        if (pkg.equals(target)) {
                            if (skipped) return false;
                            allowed = true;
                        }
                    }
                }
            }
        } catch (Exception e) {
            return false;
        }
        if (!allowed) {
            Slog.i(TAG, "TrickyStore keybox denied: uid=" + uid
                    + " not present in target list");
        }
        return allowed;
    }

    private final class LocalService implements AxSpoofManagerInternal {
        @Override
        public String getPifConfig() {
            return getCached(Settings.Secure.SPOOF_PIF_CONFIG);
        }

        @Override
        public String getPifSpoofPhotos() {
            return getCached(Settings.Secure.SPOOF_PIF_PHOTOS);
        }

        @Override
        public String getGamePropsConfig() {
            return getCached(Settings.Secure.SPOOF_GAMEPROPS_CONFIG);
        }

        @Override
        public String getTrickyStoreTarget() {
            return getCached(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        }

        @Override
        public String getTrickyStoreKeyBox() {
            if (!canReadTrickyStoreKeybox()) return null;
            long token = Binder.clearCallingIdentity();
            try {
                return getCached(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX);
            } finally {
                Binder.restoreCallingIdentity(token);
            }
        }

        @Override
        public String getTrickyStorePatch() {
            return getCached(Settings.Secure.SPOOF_TRICKYSTORE_PATCH);
        }
    }
}
