/*
 * SPDX-FileCopyrightText: 2024 Paranoid Android
 * SPDX-FileCopyrightText: 2025 Neoteric OS
 * SPDX-FileCopyrightText: 2025 Lunaris-AOSP
 * SPDX-FileCopyrightText: 2025 Project-PenguinOS
 * SPDX-License-Identifier: Apache-2.0
 *
 * Real-key leaf hacking and the software key GENERATE path are adapted from
 * Lunaris-AOSP frameworks_base (16.2) CertificateHacker/CertificateGenerator.
 */
package com.android.internal.util.arrow;

import android.app.ActivityThread;
import android.hardware.security.keymint.Algorithm;
import android.hardware.security.keymint.KeyParameter;
import android.hardware.security.keymint.KeyParameterValue;
import android.hardware.security.keymint.KeyPurpose;
import android.hardware.security.keymint.SecurityLevel;
import android.hardware.security.keymint.Tag;
import android.os.Process;
import android.system.keystore2.IKeystoreSecurityLevel;
import android.system.keystore2.KeyDescriptor;
import android.system.keystore2.KeyEntryResponse;
import android.system.keystore2.KeyMetadata;
import android.util.Log;

import com.android.internal.util.arrow.KeyboxChainGenerator.KeyGenParameters;

import java.security.KeyPair;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * @hide
 */
public class KeyboxImitationHooks {

    private static final String TAG = "KeyboxImitationHooks";
    private static final boolean DEBUG = Log.isLoggable(TAG, Log.DEBUG);

    // Prevents re-entering the hack when updateSubcomponents()/getKeyEntry() are
    // called from inside the hack itself.
    private static final ThreadLocal<Boolean> sInHack = ThreadLocal.withInitial(() -> false);

    // Default TrickyStore targets: the Play Integrity check runs inside GMS,
    // DroidGuard (shared GMS UID) and Play Store. Kept small on purpose; other
    // apps still get the real TEE key plus the leaf hack.
    private static final String[] PIF_TARGET_PACKAGES = {
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.android.vending",
            "com.google.android.contactkeys",
            "com.google.android.ims",
            "com.google.android.safetycore",
            "com.google.android.apps.walletnfcrel",
    };

    /**
     * The SPI runs in the requesting app process, so its own packages are the
     * reliable way to decide whether this is a Play Integrity target.
     */
    public static boolean isSpoofTargetProcess() {
        try {
            if (ActivityThread.getPackageManager() == null) {
                return false;
            }
            String[] packages = ActivityThread.getPackageManager()
                    .getPackagesForUid(Process.myUid());
            if (packages == null) {
                return false;
            }
            for (String pkg : packages) {
                for (String target : PIF_TARGET_PACKAGES) {
                    if (target.equals(pkg)) {
                        return true;
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Unable to resolve requesting packages", e);
        }
        return false;
    }

    private interface KeyImporter {
        KeyMetadata importKey(KeyDescriptor descriptor, KeyParameter[] args, int flags,
                byte[] keyData) throws Exception;
    }

    /**
     * Lunaris-AOSP "GENERATE" mode, adapted to the Android 13 SPI: make the
     * software key here, sign its attestation certificate with the keybox, then
     * import the private key into keystore2 and persist the certificate.
     *
     * Unlike the old fallback this key really signs, so DroidGuard gets a
     * working attested key even when the TEE refuses ATTESTATION_ID_* (-66) or
     * cannot attest at all.
     *
     * @return imported metadata, or null to let the caller use the real TEE.
     */
    /** Keystore2 binder variant used by the KeyStoreSecurityLevel backstop. */
    public static KeyMetadata maybeGenerateImportedKey(IKeystoreSecurityLevel level,
            KeyDescriptor descriptor, Collection<KeyParameter> args, int flags,
            boolean isStrongBox) {
        return maybeGenerateImportedKey(descriptor, args, flags, isStrongBox,
                (d, a, f, k) -> level.importKey(d, null, a, f, k));
    }

    /** KeyStoreSecurityLevel wrapper variant used by the KeyPairGeneratorSpi. */
    public static KeyMetadata maybeGenerateImportedKey(
            android.security.KeyStoreSecurityLevel level, KeyDescriptor descriptor,
            Collection<KeyParameter> args, int flags, boolean isStrongBox) {
        return maybeGenerateImportedKey(descriptor, args, flags, isStrongBox,
                (d, a, f, k) -> level.importKey(d, null, java.util.Arrays.asList(a), f, k));
    }

    private static KeyMetadata maybeGenerateImportedKey(KeyDescriptor descriptor,
            Collection<KeyParameter> args, int flags, boolean isStrongBox,
            KeyImporter importer) {
        if (isStrongBox || !KeyProviderManager.isKeyboxAvailable()
                || sInHack.get()) {
            return null;
        }

        KeyParameter[] parameters = args.toArray(new KeyParameter[args.size()]);
        KeyGenParameters params = new KeyGenParameters(parameters);

        if (params.attestationChallenge == null
                || params.purpose == null || !params.purpose.contains(KeyPurpose.SIGN)
                || !params.noAuthRequired
                || (params.algorithm != Algorithm.EC && params.algorithm != Algorithm.RSA)) {
            return null;
        }
        if ("CURVE_25519".equals(params.ecCurveName)) {
            return null;
        }
        if (!isSpoofTargetProcess()) {
            return null;
        }

        int uid = Process.myUid();
        try {
            KeyboxUtils.remove(uid, descriptor.alias);
            KeyPair keyPair = KeyboxChainGenerator.generateSoftwareKeyPair(params);
            if (keyPair == null) {
                return null;
            }
            List<Certificate> chain = KeyboxChainGenerator.generateCertChain(
                    uid, descriptor, params, keyPair, SecurityLevel.TRUSTED_ENVIRONMENT);
            if (chain == null || chain.isEmpty()) {
                return null;
            }

            KeyParameter[] importArgs = importArguments(parameters, params);
            byte[] privateKey = keyPair.getPrivate().getEncoded();
            if (privateKey == null) {
                return null;
            }
            KeyMetadata metadata;
            try {
                metadata = importer.importKey(descriptor, importArgs, flags, privateKey);
            } finally {
                java.util.Arrays.fill(privateKey, (byte) 0);
            }
            if (metadata == null) {
                return null;
            }

            KeyDescriptor importedKey = metadata.key != null ? metadata.key : descriptor;
            Certificate[] chainArray = chain.toArray(new Certificate[0]);
            KeyboxUtils.putCertificateChain(metadata, chainArray);
            boolean persisted = KeyboxUtils.persistCertificateChain(importedKey, chainArray);
            if (persisted) {
                KeyboxUtils.markKeyboxSigned(uid, descriptor.alias);
            }
            Log.i(TAG, "Generated and imported software key for " + descriptor.alias
                    + " uid=" + uid
                    + " certs=" + chain.size()
                    + " persisted=" + persisted
                    + " os=" + params.osVersion
                    + " patch=" + params.osPatchLevel
                    + " " + leafInfo(chainArray));
            return metadata;
        } catch (Exception e) {
            Log.e(TAG, "Failed to generate/import software key for " + descriptor.alias, e);
            return null;
        }
    }

    /**
     * KeyMint.importKey() must not receive generation-only attestation or
     * certificate tags, but it does need the curve/exponent of the key material.
     * Ported from Lunaris-AOSP AndroidKeyStoreKeyPairGeneratorSpi
     * constructKeyImportArguments().
     */
    private static KeyParameter[] importArguments(KeyParameter[] parameters,
            KeyGenParameters params) {
        List<KeyParameter> importArgs = new ArrayList<>(parameters.length);
        for (KeyParameter parameter : parameters) {
            switch (parameter.tag) {
                case Tag.ATTESTATION_CHALLENGE:
                case Tag.ATTESTATION_APPLICATION_ID:
                case Tag.ATTESTATION_ID_BRAND:
                case Tag.ATTESTATION_ID_DEVICE:
                case Tag.ATTESTATION_ID_PRODUCT:
                case Tag.ATTESTATION_ID_SERIAL:
                case Tag.ATTESTATION_ID_IMEI:
                case Tag.ATTESTATION_ID_MEID:
                case Tag.ATTESTATION_ID_MANUFACTURER:
                case Tag.ATTESTATION_ID_MODEL:
                case Tag.INCLUDE_UNIQUE_ID:
                case Tag.DEVICE_UNIQUE_ATTESTATION:
                case Tag.RESET_SINCE_ID_ROTATION:
                case Tag.KEY_SIZE:
                case Tag.EC_CURVE:
                case Tag.RSA_PUBLIC_EXPONENT:
                case Tag.CERTIFICATE_NOT_BEFORE:
                case Tag.CERTIFICATE_NOT_AFTER:
                case Tag.CERTIFICATE_SERIAL:
                case Tag.CERTIFICATE_SUBJECT:
                    break;
                default:
                    importArgs.add(parameter);
                    break;
            }
        }
        KeyParameter parameter = new KeyParameter();
        if (params.algorithm == Algorithm.EC) {
            parameter.tag = Tag.EC_CURVE;
            parameter.value = KeyParameterValue.ecCurve(params.ecCurve);
        } else {
            parameter.tag = Tag.RSA_PUBLIC_EXPONENT;
            parameter.value = KeyParameterValue.longInteger(params.rsaPublicExponent != null
                    ? params.rsaPublicExponent.longValue() : 65537L);
        }
        importArgs.add(parameter);
        return importArgs.toArray(new KeyParameter[0]);
    }

    /**
     * Rewrites the leaf of a chain returned for an existing keystore key. The
     * private key stays in the TEE; only the certificate metadata changes.
     */
    public static KeyEntryResponse onGetKeyEntry(KeyDescriptor descriptor,
            KeyEntryResponse response) {
        if (response == null || response.metadata == null
                || !KeyProviderManager.isKeyboxAvailable()
                || sInHack.get()) {
            return response;
        }

        int uid = Process.myUid();
        if (response.metadata.certificate == null) {
            return response;
        }
        if (KeyboxUtils.isKeyboxSigned(uid, descriptor.alias)) {
            dlog("chain for " + descriptor.alias + " already keybox-signed (cached)");
            return response;
        }

        sInHack.set(true);
        try {
            Certificate[] chain = KeyboxUtils.getCertificateChain(response.metadata);
            if (chain.length == 0) return response;
            if (KeyboxCertificateHacker.isKeyboxSigned(chain)) {
                KeyboxUtils.markKeyboxSigned(uid, descriptor.alias);
                dlog("chain for " + descriptor.alias + " already keybox-signed");
                return response;
            }

            Certificate[] hacked = KeyboxCertificateHacker.hackCertificateChain(
                    descriptor.alias, chain);
            if (hacked == chain) {
                dlog("chain for " + descriptor.alias + " already handled");
                return response;
            }

            KeyboxUtils.putCertificateChain(response.metadata, hacked);
            boolean persisted = KeyboxUtils.persistCertificateChain(
                    metadataKey(descriptor, response.metadata), hacked);
            if (persisted) {
                KeyboxUtils.markKeyboxSigned(uid, descriptor.alias);
            }
            Log.i(TAG, "leaf-hacked chain for " + descriptor.alias
                    + " uid=" + uid
                    + " certs=" + hacked.length
                    + " persisted=" + persisted
                    + " os=" + KeyboxChainGenerator.getOsVersion()
                    + " patch=" + KeyboxChainGenerator.getPatchLevel()
                    + " " + leafInfo(hacked));
            return response;
        } catch (Exception e) {
            Log.e(TAG, "Failed to leaf-hack key entry for " + descriptor.alias, e);
            return response;
        } finally {
            sInHack.set(false);
        }
    }

    /**
     * Applies the leaf hack to the metadata returned by the real generateKey()
     * call, so callers that use the certificate straight from the KeyPair get
     * the keybox chain too.
     */
    public static KeyMetadata onGenerateKey(KeyDescriptor descriptor, KeyMetadata metadata,
            KeyParameter[] args) {
        if (metadata == null || metadata.certificate == null
                || !KeyProviderManager.isKeyboxAvailable()
                || sInHack.get()) {
            return metadata;
        }
        if (!hasAttestationChallenge(args)) {
            dlog("no attestation challenge for " + descriptor.alias + ", leaving chain untouched");
            return metadata;
        }

        int uid = Process.myUid();
        sInHack.set(true);
        try {
            Certificate[] chain = KeyboxUtils.getCertificateChain(metadata);
            if (chain.length == 0) return metadata;

            Certificate[] hacked = KeyboxCertificateHacker.hackCertificateChain(
                    descriptor.alias, chain);
            if (hacked == chain) {
                Log.i(TAG, "generateKey for " + descriptor.alias + " uid=" + uid
                        + ": chain unchanged");
                return metadata;
            }

            KeyboxUtils.putCertificateChain(metadata, hacked);
            boolean persisted = KeyboxUtils.persistCertificateChain(
                    metadataKey(descriptor, metadata), hacked);
            if (persisted) {
                KeyboxUtils.markKeyboxSigned(uid, descriptor.alias);
            }
            Log.i(TAG, "leaf-hacked chain for " + descriptor.alias
                    + " uid=" + uid
                    + " source=generateKey"
                    + " certs=" + hacked.length
                    + " persisted=" + persisted
                    + " os=" + KeyboxChainGenerator.getOsVersion()
                    + " patch=" + KeyboxChainGenerator.getPatchLevel()
                    + " " + leafInfo(hacked));
            return metadata;
        } catch (Exception e) {
            Log.e(TAG, "Failed to leaf-hack generated key for " + descriptor.alias, e);
            return metadata;
        } finally {
            sInHack.set(false);
        }
    }

    /**
     * Backstop for calls that reach KeyStoreSecurityLevel without passing
     * through the KeyPairGeneratorSpi gate. It now imports a real software key
     * (Lunaris GENERATE mode) instead of returning a certificate for a key the
     * TEE never created.
     */
    public static KeyMetadata generateFallbackKey(IKeystoreSecurityLevel level,
            KeyDescriptor descriptor, Collection<KeyParameter> args, int flags) {
        return maybeGenerateImportedKey(level, descriptor, args, flags, false);
    }

    /**
     * Some Keymaster HALs cannot attest the device-ID tags (-66 CANNOT_ATTEST_IDS).
     * Strip them from the real generateKey() request; the keybox leaf hack adds the
     * spoofed IDs afterwards. Only applies to processes we are actually spoofing.
     */
    public static KeyParameter[] withoutAttestationIds(KeyParameter[] args) {
        if (args == null || args.length == 0
                || !KeyProviderManager.isKeyboxAvailable()
                || !KeyboxUtils.shouldSpoofAttestationIds()) {
            return args;
        }
        List<KeyParameter> filtered = new ArrayList<>(args.length);
        boolean stripped = false;
        for (KeyParameter parameter : args) {
            if (isAttestationIdTag(parameter.tag)) {
                stripped = true;
            } else {
                filtered.add(parameter);
            }
        }
        if (!stripped) return args;
        Log.i(TAG, "Dropped device-ID attestation parameters the HAL cannot attest;"
                + " the keybox leaf will carry the spoofed IDs");
        return filtered.toArray(new KeyParameter[0]);
    }

    private static boolean isAttestationIdTag(int tag) {
        switch (tag) {
            case Tag.ATTESTATION_ID_BRAND:
            case Tag.ATTESTATION_ID_DEVICE:
            case Tag.ATTESTATION_ID_PRODUCT:
            case Tag.ATTESTATION_ID_SERIAL:
            case Tag.ATTESTATION_ID_IMEI:
            case Tag.ATTESTATION_ID_MEID:
            case Tag.ATTESTATION_ID_MANUFACTURER:
            case Tag.ATTESTATION_ID_MODEL:
                return true;
            default:
                return false;
        }
    }

    private static boolean hasAttestationChallenge(KeyParameter[] args) {
        if (args == null) return false;
        for (KeyParameter parameter : args) {
            if (parameter.tag == Tag.ATTESTATION_CHALLENGE) {
                return true;
            }
        }
        return false;
    }

    private static KeyDescriptor metadataKey(KeyDescriptor fallback, KeyMetadata metadata) {
        return metadata.key != null ? metadata.key : fallback;
    }

    private static String leafInfo(Certificate[] chain) {
        if (chain.length == 0 || !(chain[0] instanceof X509Certificate)) return "";
        X509Certificate leaf = (X509Certificate) chain[0];
        return "leafIssuer=" + leaf.getIssuerX500Principal().getName();
    }

    private static void dlog(String msg) {
        if (DEBUG) Log.d(TAG, msg);
    }
}
