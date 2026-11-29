/*
 * Copyright (C) 2026 The Ashes Project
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

package com.google.android.systemui.smartspace;

import android.app.smartspace.SmartspaceAction;
import android.app.smartspace.SmartspaceTarget;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.res.Resources;
import android.database.ContentObserver;
import android.database.Cursor;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.provider.Settings;
import android.util.Log;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Reads weather from the OmniJaws content provider and turns it into a smartspace
 * weather target, so At a Glance (launcher and lock screen) can display it without
 * a Google smartspace service.
 */
final class OmniJawsWeatherSource {
    private static final String TAG = "OmniJawsWeather";

    private static final String OMNIJAWS_PACKAGE = "org.omnirom.omnijaws";
    private static final Uri WEATHER_URI =
            Uri.parse("content://org.omnirom.omnijaws.provider/weather");
    private static final Uri SETTINGS_URI =
            Uri.parse("content://org.omnirom.omnijaws.provider/settings");
    private static final String ACTION_WEATHER_UPDATE =
            "org.omnirom.omnijaws.WEATHER_UPDATE";
    private static final String ACTION_WEATHER_ERROR =
            "org.omnirom.omnijaws.WEATHER_ERROR";

    private static final String[] SETTINGS_PROJECTION = {"enabled", "units"};
    private static final String[] WEATHER_PROJECTION = {
            "city", "temperature", "condition", "condition_code"
    };

    // OmniJaws ships its condition drawables as <prefix>_<conditionCode>.
    private static final String[] ICON_PREFIXES =
            {"weatherclient", "outline", "google", "weather"};

    // Keys understood by com.android.systemui.plugins.WeatherData#fromBundle().
    private static final String EXTRA_DESCRIPTION = "description";
    private static final String EXTRA_STATE = "state";
    private static final String EXTRA_USE_CELSIUS = "use_celsius";
    private static final String EXTRA_TEMPERATURE = "temperature";
    private static final String EXTRA_SCREEN = "SCREEN_EXTRA";

    private final Context mContext;
    private final ContentResolver mResolver;
    private final Runnable mCallback;
    private final Handler mMainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService mExecutor = Executors.newSingleThreadExecutor();

    private volatile SmartspaceTarget mTarget;

    private final ContentObserver mObserver = new ContentObserver(mMainHandler) {
        @Override
        public void onChange(boolean selfChange, Uri uri) {
            refresh();
        }
    };

    private final BroadcastReceiver mReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            refresh();
        }
    };

    OmniJawsWeatherSource(Context context, Runnable callback) {
        mContext = context.getApplicationContext();
        mResolver = mContext.getContentResolver();
        mCallback = callback;

        mResolver.registerContentObserver(WEATHER_URI, false, mObserver);
        mResolver.registerContentObserver(SETTINGS_URI, false, mObserver);
        mResolver.registerContentObserver(Settings.Secure.getUriFor(
                Settings.Secure.LOCK_SCREEN_WEATHER_ENABLED), false, mObserver);

        IntentFilter filter = new IntentFilter();
        filter.addAction(ACTION_WEATHER_UPDATE);
        filter.addAction(ACTION_WEATHER_ERROR);
        mContext.registerReceiver(mReceiver, filter, Context.RECEIVER_EXPORTED);

        refresh();
    }

    SmartspaceTarget getTarget() {
        return mTarget;
    }

    void refresh() {
        mExecutor.execute(() -> {
            final SmartspaceTarget target = queryWeather();
            mMainHandler.post(() -> {
                mTarget = target;
                mCallback.run();
            });
        });
    }

    private SmartspaceTarget queryWeather() {
        if (Settings.Secure.getInt(mResolver,
                Settings.Secure.LOCK_SCREEN_WEATHER_ENABLED, 1) == 0) {
            return null;
        }

        boolean enabled = false;
        boolean metric = true;
        try (Cursor c = mResolver.query(SETTINGS_URI, SETTINGS_PROJECTION,
                null, null, null)) {
            if (c != null && c.moveToFirst()) {
                enabled = c.getInt(0) == 1;
                metric = c.getInt(1) == 0;
            }
        } catch (Exception e) {
            Log.w(TAG, "OmniJaws settings unavailable", e);
            return null;
        }
        if (!enabled) {
            return null;
        }

        try (Cursor c = mResolver.query(WEATHER_URI, WEATHER_PROJECTION,
                null, null, null)) {
            if (c == null || !c.moveToFirst()) {
                return null;
            }
            final String city = c.getString(0);
            final int temperature = Math.round(c.getFloat(1));
            final String condition = c.getString(2);
            final int conditionCode = c.getInt(3);
            return buildTarget(city, temperature, condition, conditionCode, metric);
        } catch (Exception e) {
            Log.w(TAG, "OmniJaws weather unavailable", e);
            return null;
        }
    }

    private SmartspaceTarget buildTarget(String city, int temperature, String condition,
            int conditionCode, boolean metric) {
        final String unit = metric ? "C" : "F";
        final String temperatureText = temperature + "\u00b0" + unit;
        final String subtitle = condition == null || condition.isEmpty()
                ? temperatureText : temperatureText + " \u00b7 " + condition;

        final Bundle extras = new Bundle();
        extras.putString(EXTRA_DESCRIPTION, condition);
        extras.putInt(EXTRA_STATE, conditionCode);
        extras.putBoolean(EXTRA_USE_CELSIUS, metric);
        extras.putString(EXTRA_TEMPERATURE, String.valueOf(temperature));
        extras.putInt(EXTRA_SCREEN, 3);

        final SmartspaceAction headerAction = new SmartspaceAction.Builder(
                "omnijaws_weather", temperatureText)
                .setSubtitle(subtitle)
                .setIcon(loadConditionIcon(conditionCode))
                .build();
        final SmartspaceAction baseAction = new SmartspaceAction.Builder(
                "omnijaws_weather", city == null ? OMNIJAWS_PACKAGE : city)
                .setExtras(extras)
                .build();

        final long now = System.currentTimeMillis();
        return new SmartspaceTarget.Builder("omnijaws_weather",
                new ComponentName(mContext, BcSmartspaceDataProvider.class),
                Process.myUserHandle())
                .setFeatureType(SmartspaceTarget.FEATURE_WEATHER)
                .setHeaderAction(headerAction)
                .setBaseAction(baseAction)
                .setCreationTimeMillis(now - 60 * 60 * 1000L)
                .setExpiryTimeMillis(now + 24 * 60 * 60 * 1000L)
                .build();
    }

    /**
     * OmniJaws keeps its condition drawables in its own package as
     * {@code <prefix>_<conditionCode>}. Resolve one so the smartspace card shows the
     * same 20dp condition icon Voltage's At a Glance does; the card silently drops
     * the icon if this returns null.
     */
    private Icon loadConditionIcon(int conditionCode) {
        try {
            Resources res = mContext.getPackageManager()
                    .getResourcesForApplication(OMNIJAWS_PACKAGE);
            for (String prefix : ICON_PREFIXES) {
                int id = res.getIdentifier(prefix + "_" + conditionCode,
                        "drawable", OMNIJAWS_PACKAGE);
                if (id != 0) {
                    return Icon.createWithResource(OMNIJAWS_PACKAGE, id);
                }
            }
            int id = res.getIdentifier("weatherclient_na", "drawable", OMNIJAWS_PACKAGE);
            return id == 0 ? null : Icon.createWithResource(OMNIJAWS_PACKAGE, id);
        } catch (PackageManager.NameNotFoundException e) {
            Log.w(TAG, "OmniJaws icon pack unavailable", e);
            return null;
        }
    }
}
