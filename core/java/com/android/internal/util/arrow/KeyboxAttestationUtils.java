/*
 * SPDX-FileCopyrightText: 2025 Lunaris-AOSP
 * SPDX-FileCopyrightText: 2025 Project-PenguinOS
 * SPDX-License-Identifier: Apache-2.0
 *
 * Adapted from Lunaris-AOSP frameworks_base (16.2) / Project-PenguinOS.
 */
package com.android.internal.util.arrow;

import android.hardware.security.keymint.IKeyMintDevice;
import android.os.Build;
import android.os.IBinder;
import android.os.ServiceManager;
import android.os.SystemProperties;
import android.os.VintfObject;
import android.util.Log;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.util.Locale;

/**
 * Verified-boot values used for the RootOfTrust attestation field.
 *
 * The real TEE value is preferred by the leaf hack; these helpers only provide
 * a deterministic fallback when the TEE does not expose one (or when the
 * software certificate-generation fallback is used).
 *
 * @hide
 */
public final class KeyboxAttestationUtils {
    private static final String TAG = "KeyboxAttestationUtils";

    private static final String PROP_VB_PUBLIC_KEY = "ro.boot.vbmeta.public_key_digest";
    private static final String PROP_VB_DIGEST = "ro.boot.vbmeta.digest";

    private static volatile int sKeyMintAidlVersion;

    private KeyboxAttestationUtils() {}

    /**
     * Value of the KeyDescription attestationVersion field for this platform.
     *
     * Ported from Lunaris-AOSP frameworks_base (16.2)
     * core/java/android/security/trickystore/AttestationUtils.java:
     * getSdkAttestVersion()/getAttestVersion(). Android 13 is KeyMint 2, i.e.
     * 200, but the version of the HAL actually running is authoritative so an
     * older Keymaster 4 vendor image keeps attesting 4 while a KeyMint HAL is
     * never over-claimed.
     */
    public static int getAttestVersion() {
        final int sdkVersion = getSdkAttestVersion();
        final int halVersion = getKeyMintAidlVersion();
        if (halVersion > 0 && sdkVersion >= 100) {
            return Math.min(sdkVersion, halVersion * 100);
        }
        return sdkVersion;
    }

    /** Value of the KeyDescription keymasterVersion field. */
    public static int getKeymasterVersion() {
        int attestVersion = getAttestVersion();
        return attestVersion == 4 ? 41 : attestVersion;
    }

    private static int getSdkAttestVersion() {
        switch (Build.VERSION.SDK_INT) {
            case Build.VERSION_CODES.Q:
            case Build.VERSION_CODES.R:
                return 4;
            case Build.VERSION_CODES.S:
            case Build.VERSION_CODES.S_V2:
                return 100;
            case Build.VERSION_CODES.TIRAMISU:
                return 200;
            case 34: // UPSIDE_DOWN_CAKE
            case 35: // VANILLA_ICE_CREAM
                return 300;
            default:
                return Build.VERSION.SDK_INT >= 37 ? 500 : 400;
        }
    }

    private static int getKeyMintAidlVersion() {
        int cached = sKeyMintAidlVersion;
        if (cached != 0) return cached;
        synchronized (KeyboxAttestationUtils.class) {
            cached = sKeyMintAidlVersion;
            if (cached != 0) return cached;

            int declared = findDeclaredKeyMintVersion();
            int running = findRunningKeyMintVersion();
            int detected = declared > 0
                    ? (running > 0 ? Math.min(declared, running) : declared)
                    : running;
            if (detected > 0) {
                sKeyMintAidlVersion = detected;
                Log.i(TAG, "KeyMint HAL version: VINTF=" + declared
                        + ", runtime=" + running + ", effective=" + detected);
                return detected;
            }
            sKeyMintAidlVersion = -1;
            Log.i(TAG, "No KeyMint AIDL HAL found; using the Android SDK attestation version");
            return -1;
        }
    }

    private static int findDeclaredKeyMintVersion() {
        try {
            String[] entries = VintfObject.getHalNamesAndVersions();
            if (entries == null) return -1;
            int version = -1;
            for (String entry : entries) {
                if (entry == null) continue;
                String prefix = "android.hardware.security.keymint@";
                if (!entry.startsWith(prefix)) continue;
                try {
                    int v = Integer.parseInt(entry.substring(prefix.length()));
                    if (v > 0 && v < 100) {
                        version = version < 1 ? v : Math.min(version, v);
                    }
                } catch (NumberFormatException ignored) {
                }
            }
            return version;
        } catch (RuntimeException | LinkageError e) {
            Log.d(TAG, "Unable to query VINTF HAL versions", e);
            return -1;
        }
    }

    private static int findRunningKeyMintVersion() {
        try {
            IBinder binder = ServiceManager.checkService(
                    "android.hardware.security.keymint.IKeyMintDevice/default");
            if (binder == null) return -1;
            IKeyMintDevice device = IKeyMintDevice.Stub.asInterface(binder);
            int version = device.getInterfaceVersion();
            return version > 0 && version < 100 ? version : -1;
        } catch (Exception | LinkageError e) {
            Log.d(TAG, "Unable to query runtime KeyMint HAL version", e);
            return -1;
        }
    }

    /**
     * Android attestation OS version (e.g. 130000 for Android 13). This has to
     * follow the platform, not the PIF release string: the certificate is
     * checked against the platform that produced it.
     */
    public static int getOsVersion() {
        switch (Build.VERSION.SDK_INT) {
            case Build.VERSION_CODES.Q:
                return 100000;
            case Build.VERSION_CODES.R:
                return 110000;
            case Build.VERSION_CODES.S:
                return 120000;
            case Build.VERSION_CODES.S_V2:
                return 120100;
            case Build.VERSION_CODES.TIRAMISU:
                return 130000;
            case 34: // UPSIDE_DOWN_CAKE
                return 140000;
            case 35: // VANILLA_ICE_CREAM
                return 150000;
            default:
                return (Build.VERSION.SDK_INT - 20) * 10000;
        }
    }

    /** OS patch level as YYYYMM, or YYYYMMDD when {@code longFormat}. */
    public static int getPatchLevel(boolean longFormat) {
        String patchLevel = null;
        if (KeyboxUtils.shouldSpoofAttestationIds()) {
            patchLevel = KeyboxChainGenerator.getProfileValue("SECURITY_PATCH");
        }
        if (patchLevel == null || patchLevel.isEmpty()) {
            patchLevel = Build.VERSION.SECURITY_PATCH;
        }
        if (patchLevel == null || patchLevel.isEmpty()) {
            patchLevel = SystemProperties.get("ro.build.version.security_patch", "");
        }
        return convertPatchLevel(patchLevel, longFormat);
    }

    public static int getVendorPatchLevel(boolean longFormat) {
        return getPatchLevel(longFormat);
    }

    public static int getBootPatchLevel(boolean longFormat) {
        return getPatchLevel(longFormat);
    }

    private static int convertPatchLevel(String patchLevel, boolean longFormat) {
        try {
            String[] parts = patchLevel.split("-");
            int year = Integer.parseInt(parts[0]);
            int month = Integer.parseInt(parts[1]);
            if (longFormat) {
                int day = Integer.parseInt(parts[2]);
                return year * 10000 + month * 100 + day;
            }
            return year * 100 + month;
        } catch (Exception e) {
            Log.e(TAG, "Invalid patch level: " + patchLevel, e);
            return 202404;
        }
    }

    public static boolean isNullOrZero(byte[] value) {
        if (value == null || value.length == 0) return true;
        for (byte b : value) {
            if (b != 0) return false;
        }
        return true;
    }

    public static byte[] getBootKey() {
        byte[] fromProp = getPropDigest(PROP_VB_PUBLIC_KEY);
        if (fromProp != null) return fromProp;
        return getKeyboxDigest("bootkey");
    }

    public static byte[] getPropBootHash() {
        return getPropDigest(PROP_VB_DIGEST);
    }

    public static byte[] getBootHash() {
        byte[] fromProp = getPropDigest(PROP_VB_DIGEST);
        if (fromProp != null) return fromProp;
        return getKeyboxDigest("boothash");
    }

    private static byte[] getPropDigest(String prop) {
        String value = SystemProperties.get(prop, "");
        if (value.length() != 64) return null;
        try {
            byte[] result = new byte[32];
            for (int i = 0; i < 32; i++) {
                int hi = Character.digit(value.charAt(i * 2), 16);
                int lo = Character.digit(value.charAt(i * 2 + 1), 16);
                if (hi < 0 || lo < 0) return null;
                result[i] = (byte) ((hi << 4) | lo);
            }
            return result;
        } catch (RuntimeException e) {
            Log.w(TAG, "Unable to parse " + prop, e);
            return null;
        }
    }

    /**
     * Deterministic fallback tied to the loaded keybox, so the attested value
     * does not change on every boot when the bootloader property is missing.
     */
    private static byte[] getKeyboxDigest(String domain) {
        try {
            KeyboxUtils.Keybox keybox = KeyboxUtils.getSigningKeybox("EC");
            if (keybox == null) keybox = KeyboxUtils.getSigningKeybox("RSA");
            if (keybox == null || keybox.certificates.isEmpty()) return new byte[32];

            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            if (domain != null) {
                digest.update(domain.getBytes(StandardCharsets.UTF_8));
            }
            Certificate certificate = keybox.certificates.get(0);
            return digest.digest(certificate.getEncoded());
        } catch (Exception e) {
            Log.w(TAG, "Unable to derive " + domain + " from keybox", e);
            return new byte[32];
        }
    }

    static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.ROOT, "%02x", b));
        }
        return sb.toString();
    }
}
