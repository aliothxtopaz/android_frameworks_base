/*
 * SPDX-FileCopyrightText: 2025 Neoteric OS
 * SPDX-FileCopyrightText: 2025 The halogenOS Project
 * SPDX-License-Identifier: Apache-2.0
 */
package com.android.internal.util.arrow;

import android.app.ActivityThread;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.res.Resources;
import android.hardware.security.keymint.Algorithm;
import android.hardware.security.keymint.EcCurve;
import android.hardware.security.keymint.KeyOrigin;
import android.hardware.security.keymint.KeyParameter;
import android.hardware.security.keymint.Tag;
import android.os.Binder;
import android.os.Build;
import android.os.SystemProperties;
import android.os.UserHandle;
import android.security.keystore.KeyProperties;
import android.system.keystore2.KeyDescriptor;
import android.util.Log;

import android.annotation.Nullable;

import com.android.internal.org.bouncycastle.asn1.ASN1Boolean;
import com.android.internal.org.bouncycastle.asn1.ASN1Encodable;
import com.android.internal.org.bouncycastle.asn1.ASN1Enumerated;
import com.android.internal.org.bouncycastle.asn1.ASN1Integer;
import com.android.internal.org.bouncycastle.asn1.ASN1ObjectIdentifier;
import com.android.internal.org.bouncycastle.asn1.ASN1OctetString;
import com.android.internal.org.bouncycastle.asn1.ASN1Sequence;
import com.android.internal.org.bouncycastle.asn1.DERNull;
import com.android.internal.org.bouncycastle.asn1.DEROctetString;
import com.android.internal.org.bouncycastle.asn1.DERSequence;
import com.android.internal.org.bouncycastle.asn1.DERSet;
import com.android.internal.org.bouncycastle.asn1.DERTaggedObject;
import com.android.internal.org.bouncycastle.asn1.x500.X500Name;
import com.android.internal.org.bouncycastle.asn1.x509.Extension;
import com.android.internal.org.bouncycastle.asn1.x509.KeyUsage;
import com.android.internal.org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import com.android.internal.org.bouncycastle.asn1.x509.Time;
import com.android.internal.org.bouncycastle.cert.X509CertificateHolder;
import com.android.internal.org.bouncycastle.cert.X509v3CertificateBuilder;
import com.android.internal.org.bouncycastle.jce.provider.BouncyCastleProvider;
import com.android.internal.org.bouncycastle.operator.ContentSigner;
import com.android.internal.org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

import javax.security.auth.x500.X500Principal;

/**
 * @hide
 */
public final class KeyboxChainGenerator {

    private static final String TAG = "KeyboxChainGenerator";
    private static final boolean DEBUG = Log.isLoggable(TAG, Log.DEBUG);

    private static final int ATTESTATION_APPLICATION_ID_PACKAGE_INFOS_INDEX = 0;
    private static final int ATTESTATION_APPLICATION_ID_SIGNATURE_DIGESTS_INDEX = 1;
    private static final int ATTESTATION_PACKAGE_INFO_PACKAGE_NAME_INDEX = 0;
    private static final int ATTESTATION_PACKAGE_INFO_VERSION_INDEX = 1;

    public static List<Certificate> generateCertChain(int uid, KeyDescriptor descriptor, KeyGenParameters params) {
        KeyPair kp = generateSoftwareKeyPair(params);
        if (kp == null) {
            return null;
        }
        return generateCertChain(uid, descriptor, params, kp,
                android.hardware.security.keymint.SecurityLevel.TRUSTED_ENVIRONMENT);
    }

    /**
     * Software key pair used when the TEE cannot produce an attestable key.
     * Ported from Lunaris-AOSP CertificateGenerator.generateKeyPair().
     */
    public static KeyPair generateSoftwareKeyPair(KeyGenParameters params) {
        try {
            KeyPairGenerator kpg;
            if (Objects.equals(params.algorithm, Algorithm.EC)) {
                kpg = KeyPairGenerator.getInstance("EC");
                kpg.initialize(new ECGenParameterSpec(params.ecCurveName));
            } else if (Objects.equals(params.algorithm, Algorithm.RSA)) {
                kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(new RSAKeyGenParameterSpec(params.keySize,
                        params.rsaPublicExponent != null
                                ? params.rsaPublicExponent : RSAKeyGenParameterSpec.F4));
            } else {
                Log.e(TAG, "Unsupported algorithm: " + params.algorithm);
                return null;
            }
            return kpg.generateKeyPair();
        } catch (Exception e) {
            Log.e(TAG, "Failed to generate software key pair", e);
            return null;
        }
    }

    public static List<Certificate> generateCertChain(int uid, KeyDescriptor descriptor,
            KeyGenParameters params, KeyPair kp, int securityLevel) {
        dlog("Requested KeyPair with alias: " + descriptor.alias);
        int size = params.keySize;
        try {
            if (kp == null) {
                dlog("No key pair");
                return null;
            }
            // Real KeyMint rejects >128-byte challenges; don't generate a
            // certificate for a request the TEE would have refused.
            if (params.attestationChallenge == null
                    || params.attestationChallenge.length > 128) {
                Log.e(TAG, "Missing or oversized attestation challenge");
                return null;
            }

            final String keyboxAlgorithm = Objects.equals(params.algorithm, Algorithm.EC)
                    ? KeyProperties.KEY_ALGORITHM_EC
                    : KeyProperties.KEY_ALGORITHM_RSA;
            KeyboxUtils.Keybox keybox = KeyboxUtils.getSigningKeybox(keyboxAlgorithm);
            if (keybox == null) {
                dlog("No usable keybox for " + keyboxAlgorithm + ", not spoofing");
                return null;
            }
            X509CertificateHolder issuer = new X509CertificateHolder(
                    keybox.certificates.get(0).getEncoded());
            X509Certificate issuerCert = (X509Certificate) keybox.certificates.get(0);
            Date notBefore = params.certificateNotBefore != null
                    ? params.certificateNotBefore : new Date();
            Date notAfter = params.certificateNotAfter != null
                    ? params.certificateNotAfter : issuerCert.getNotAfter();
            X500Name subject = params.certificateSubject != null
                    ? params.certificateSubject
                    : new X500Name("CN=Android Keystore Key");
            X509v3CertificateBuilder certBuilder = new X509v3CertificateBuilder(
                    issuer.getSubject(),
                    params.certificateSerial != null
                            ? params.certificateSerial : BigInteger.ONE,
                    new Time(notBefore),
                    new Time(notAfter),
                    subject,
                    SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded())
            );

            int keyUsageBits = keyUsageFromPurposes(params.purpose);
            if (keyUsageBits != 0) {
                certBuilder.addExtension(Extension.keyUsage, true,
                        new KeyUsage(keyUsageBits));
            }
            Extension attestation = createExtension(params, uid, securityLevel);
            if (attestation == null) {
                Log.e(TAG, "Failed to build attestation extension");
                return null;
            }
            certBuilder.addExtension(attestation);

            ContentSigner contentSigner = "EC".equalsIgnoreCase(keybox.privateKey.getAlgorithm())
                    ? new JcaContentSignerBuilder("SHA256withECDSA").build(keybox.privateKey)
                    : new JcaContentSignerBuilder("SHA256withRSA").build(keybox.privateKey);
            X509CertificateHolder certHolder = certBuilder.build(contentSigner);
            Certificate leaf = KeyboxUtils.getCertificateFromHolder(certHolder);
            ((X509Certificate) leaf).verify(issuerCert.getPublicKey());
            List<Certificate> chain = new ArrayList<>(keybox.certificates);
            chain.add(0, leaf);
            dlog("Successfully generated X500 Cert for alias: " + descriptor.alias);
            return chain;
        } catch (Throwable t) {
            Log.e(TAG, Log.getStackTraceString(t));
        }
        return null;
    }

    private static ASN1Encodable[] fromIntList(List<Integer> list) {
        ASN1Encodable[] result = new ASN1Encodable[list.size()];
        for (int i = 0; i < list.size(); i++) {
            result[i] = new ASN1Integer(list.get(i));
        }
        return result;
    }

    /** Same purpose -> KeyUsage mapping stock KeyMint uses. */
    private static int keyUsageFromPurposes(List<Integer> purposes) {
        int bits = 0;
        for (int purpose : purposes) {
            switch (purpose) {
                case 2: bits |= KeyUsage.digitalSignature; break;  // SIGN
                case 1: bits |= KeyUsage.dataEncipherment; break;  // DECRYPT
                case 5: bits |= KeyUsage.keyEncipherment; break;   // WRAP_KEY
                case 6: bits |= KeyUsage.keyAgreement; break;      // AGREE_KEY
                case 7: bits |= KeyUsage.keyCertSign; break;       // ATTEST_KEY
                default: break;
            }
        }
        return bits;
    }

    private static Extension createExtension(KeyGenParameters params, int uid, int securityLevel) {
        try {
            Context context = ActivityThread.currentApplication();
            if (context == null && ActivityThread.currentActivityThread() != null) {
                context = ActivityThread.currentActivityThread().getSystemContext();
            }
            if (context == null) {
                Log.e(TAG, "Context is null in createExtension");
                return null;
            }

            byte[] verifiedBootKey = KeyboxAttestationUtils.getBootKey();
            byte[] verifiedBootHash = KeyboxAttestationUtils.getBootHash();

            ASN1Encodable[] rootOfTrustEncodables = {
                    new DEROctetString(verifiedBootKey),
                    ASN1Boolean.TRUE,
                    new ASN1Enumerated(0),
                    new DEROctetString(verifiedBootHash)
            };

            ASN1Sequence rootOfTrustSeq = new DERSequence(rootOfTrustEncodables);

            // AuthorizationList entries are emitted in ascending tag order, as
            // KeyMint does. Ported from Lunaris-AOSP CertificateGenerator.
            TreeMap<Integer, ASN1Encodable> tee = new TreeMap<>();
            if (!params.purpose.isEmpty()) {
                tee.put(tagNo(Tag.PURPOSE), new DERSet(fromIntList(params.purpose)));
            }
            tee.put(tagNo(Tag.ALGORITHM), new ASN1Integer(params.algorithm));
            tee.put(tagNo(Tag.KEY_SIZE), new ASN1Integer(params.keySize));
            if (!params.digest.isEmpty()) {
                tee.put(tagNo(Tag.DIGEST), new DERSet(fromIntList(params.digest)));
            }
            if (!params.padding.isEmpty()) {
                tee.put(tagNo(Tag.PADDING), new DERSet(fromIntList(params.padding)));
            }
            if (Objects.equals(params.algorithm, Algorithm.EC)) {
                tee.put(tagNo(Tag.EC_CURVE), new ASN1Integer(params.ecCurve));
            } else if (Objects.equals(params.algorithm, Algorithm.RSA)) {
                tee.put(tagNo(Tag.RSA_PUBLIC_EXPONENT), new ASN1Integer(
                        params.rsaPublicExponent != null
                                ? params.rsaPublicExponent : RSAKeyGenParameterSpec.F4));
                if (!params.rsaOaepMgfDigest.isEmpty()) {
                    tee.put(tagNo(Tag.RSA_OAEP_MGF_DIGEST),
                            new DERSet(fromIntList(params.rsaOaepMgfDigest)));
                }
            }
            tee.put(tagNo(Tag.NO_AUTH_REQUIRED), DERNull.INSTANCE);
            tee.put(tagNo(Tag.ORIGIN), new ASN1Integer(KeyOrigin.GENERATED));
            tee.put(tagNo(Tag.ROOT_OF_TRUST), rootOfTrustSeq);
            tee.put(tagNo(Tag.OS_VERSION), new ASN1Integer(KeyboxAttestationUtils.getOsVersion()));
            tee.put(tagNo(Tag.OS_PATCHLEVEL),
                    new ASN1Integer(KeyboxAttestationUtils.getPatchLevel(false)));
            tee.put(tagNo(Tag.VENDOR_PATCHLEVEL),
                    new ASN1Integer(KeyboxAttestationUtils.getVendorPatchLevel(true)));
            tee.put(tagNo(Tag.BOOT_PATCHLEVEL),
                    new ASN1Integer(KeyboxAttestationUtils.getBootPatchLevel(true)));

            // Support device properties attestation. The requested IDs are already
            // read from the spoofed Build fields in the target process; the PIF
            // profile wins so the certificate and GMS-visible Build cannot diverge.
            if (params.brand != null) {
                tee.put(tagNo(Tag.ATTESTATION_ID_BRAND),
                        new DEROctetString(idValue(params.brand, "BRAND")));
            }
            if (params.device != null) {
                tee.put(tagNo(Tag.ATTESTATION_ID_DEVICE),
                        new DEROctetString(idValue(params.device, "DEVICE")));
            }
            if (params.product != null) {
                tee.put(tagNo(Tag.ATTESTATION_ID_PRODUCT),
                        new DEROctetString(idValue(params.product, "PRODUCT")));
            }
            if (params.manufacturer != null) {
                tee.put(tagNo(Tag.ATTESTATION_ID_MANUFACTURER),
                        new DEROctetString(idValue(params.manufacturer, "MANUFACTURER")));
            }
            if (params.model != null) {
                tee.put(tagNo(Tag.ATTESTATION_ID_MODEL),
                        new DEROctetString(idValue(params.model, "MODEL")));
            }

            TreeMap<Integer, ASN1Encodable> software = new TreeMap<>();
            software.put(tagNo(Tag.CREATION_DATETIME),
                    new ASN1Integer(System.currentTimeMillis()));
            try {
                software.put(tagNo(Tag.ATTESTATION_APPLICATION_ID), createApplicationId(uid));
            } catch (Throwable t) {
                Log.w(TAG, "Failed to create application ID", t);
            }

            ASN1Encodable[] teeEnforcedEncodables = toAuthorizationList(tee);
            ASN1Encodable[] softwareEnforced = toAuthorizationList(software);

            ASN1OctetString keyDescriptionOctetStr = getAsn1OctetString(
                    teeEnforcedEncodables, softwareEnforced, params, securityLevel);

            return new Extension(new ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17"),
                    false, keyDescriptionOctetStr);
        } catch (Throwable t) {
            Log.e(TAG, Log.getStackTraceString(t));
        }
        return null;
    }

    private static ASN1Encodable[] toAuthorizationList(TreeMap<Integer, ASN1Encodable> fields) {
        ASN1Encodable[] result = new ASN1Encodable[fields.size()];
        int i = 0;
        for (java.util.Map.Entry<Integer, ASN1Encodable> entry : fields.entrySet()) {
            result[i++] = new DERTaggedObject(true, entry.getKey(), entry.getValue());
        }
        return result;
    }

    private static int tagNo(int tag) {
        return tag & 0x0FFFFFFF;
    }

    static int getOsVersion() {
        return KeyboxAttestationUtils.getOsVersion();
    }

    static int getPatchLevel() {
        return KeyboxAttestationUtils.getPatchLevel(false);
    }

    static int getPatchLevelLong() {
        return KeyboxAttestationUtils.getPatchLevel(true);
    }

    private static final String PIHOOKS_PREFIX = "persist.sys.pihooks_";

    /** Same fallback the in-process hooks use when the resource array is unavailable. */
    private static final String[] FALLBACK_PROFILE = {
            "BRAND:google",
            "DEVICE:caiman",
            "PRODUCT:caiman_beta",
            "MANUFACTURER:Google",
            "MODEL:Pixel 9 Pro",
            "RELEASE:16",
            "SECURITY_PATCH:2025-10-05",
    };

    private static HashMap<String, String> sProfile;

    private static synchronized HashMap<String, String> getProfile() {
        if (sProfile != null) return sProfile;
        HashMap<String, String> profile = new HashMap<>();
        try {
            for (String entry : Resources.getSystem().getStringArray(
                    com.android.internal.R.array.config_certifiedBuildProperties)) {
                putProfileEntry(profile, entry);
            }
        } catch (Exception e) {
            Log.w(TAG, "Certified build properties not available", e);
        }
        for (String entry : FALLBACK_PROFILE) {
            putProfileEntry(profile, entry);
        }
        sProfile = profile;
        return profile;
    }

    private static void putProfileEntry(HashMap<String, String> profile, String entry) {
        int split = entry.indexOf(':');
        if (split <= 0) return;
        String key = entry.substring(0, split).trim();
        if (key.startsWith("VERSION.")) key = key.substring("VERSION.".length());
        profile.putIfAbsent(key, entry.substring(split + 1).trim());
    }

    /** Value of the spoofed build profile, or null if neither a PIF nor the fallback has it. */
    static String getProfileValue(String key) {
        return profileValue(key);
    }

    private static String profileValue(String key) {
        String value = SystemProperties.get(PIHOOKS_PREFIX + key, "");
        if (value.isEmpty()) {
            value = SystemProperties.get(PIHOOKS_PREFIX + "VERSION." + key, "");
        }
        return value.isEmpty() ? getProfile().get(key) : value;
    }

    private static byte[] idValue(byte[] requested, String key) {
        if (!KeyboxUtils.shouldSpoofAttestationIds()) {
            return requested;
        }
        String value = profileValue(key);
        return value == null ? requested : value.getBytes(StandardCharsets.UTF_8);
    }

    private static ASN1OctetString getAsn1OctetString(ASN1Encodable[] teeEnforcedEncodables, ASN1Encodable[] softwareEnforcedEncodables, KeyGenParameters params, int securityLevel) throws IOException {
        ASN1Integer attestationVersion = new ASN1Integer(KeyboxAttestationUtils.getAttestVersion());
        ASN1Enumerated attestationSecurityLevel = new ASN1Enumerated(securityLevel);
        ASN1Integer keymasterVersion = new ASN1Integer(KeyboxAttestationUtils.getKeymasterVersion());
        ASN1Enumerated keymasterSecurityLevel = new ASN1Enumerated(securityLevel);
        ASN1OctetString attestationChallenge = new DEROctetString(params.attestationChallenge);
        ASN1OctetString uniqueId = new DEROctetString(new byte[0]);
        ASN1Encodable softwareEnforced = new DERSequence(softwareEnforcedEncodables);
        ASN1Sequence teeEnforced = new DERSequence(teeEnforcedEncodables);

        ASN1Encodable[] keyDescriptionEncodables = {attestationVersion, attestationSecurityLevel, keymasterVersion,
                keymasterSecurityLevel, attestationChallenge, uniqueId, softwareEnforced, teeEnforced};

        ASN1Sequence keyDescriptionHackSeq = new DERSequence(keyDescriptionEncodables);

        return new DEROctetString(keyDescriptionHackSeq);
    }

    /**
     * Ported from Lunaris-AOSP CertificateGenerator.createApplicationId().
     * Uses the signing-certificate history so the attested application ID matches
     * what the platform reports on Android 13+.
     */
    private static DEROctetString createApplicationId(int uid) throws Throwable {
        Context context = ActivityThread.currentApplication();
        if (context == null && ActivityThread.currentActivityThread() != null) {
            context = ActivityThread.currentActivityThread().getSystemContext();
        }
        if (context == null) {
            throw new IllegalStateException("createApplicationId: no application or system context");
        }

        PackageManager pm = context.getPackageManager();
        if (pm == null) {
            throw new IllegalStateException("createApplicationId: PackageManager not found!");
        }

        String[] packages = pm.getPackagesForUid(uid);
        if (packages == null || packages.length == 0) {
            throw new IllegalStateException("No packages found for UID: " + uid);
        }

        List<ASN1Encodable> packageInfoList = new ArrayList<>(packages.length);
        Set<Digest> signatures = new HashSet<>();
        MessageDigest dg = MessageDigest.getInstance("SHA-256");

        for (String name : packages) {
            PackageInfo info;
            try {
                info = pm.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES);
            } catch (PackageManager.NameNotFoundException e) {
                Log.w(TAG, "Package not found: " + name);
                continue;
            }
            if (info == null) continue;

            ASN1Encodable[] arr = new ASN1Encodable[2];
            arr[ATTESTATION_PACKAGE_INFO_PACKAGE_NAME_INDEX] =
                    new DEROctetString(name.getBytes(StandardCharsets.UTF_8));
            arr[ATTESTATION_PACKAGE_INFO_VERSION_INDEX] =
                    new ASN1Integer(info.getLongVersionCode());
            packageInfoList.add(new DERSequence(arr));

            if (info.signingInfo != null) {
                Signature[] signers = info.signingInfo.hasMultipleSigners()
                        ? info.signingInfo.getApkContentsSigners()
                        : info.signingInfo.getSigningCertificateHistory();
                if (signers != null) {
                    for (Signature s : signers) {
                        if (s != null) signatures.add(new Digest(dg.digest(s.toByteArray())));
                    }
                }
            }
        }

        ASN1Encodable[] signaturesAA = new ASN1Encodable[signatures.size()];
        int i = 0;
        for (Digest d : signatures) {
            signaturesAA[i++] = new DEROctetString(d.getDigest());
        }

        ASN1Encodable[] applicationIdAA = new ASN1Encodable[2];
        applicationIdAA[ATTESTATION_APPLICATION_ID_PACKAGE_INFOS_INDEX] =
                new DERSet(packageInfoList.toArray(new ASN1Encodable[0]));
        applicationIdAA[ATTESTATION_APPLICATION_ID_SIGNATURE_DIGESTS_INDEX] =
                new DERSet(signaturesAA);

        return new DEROctetString(new DERSequence(applicationIdAA).getEncoded());
    }

    public static final class Digest {
        private final byte[] digest;

        public Digest(byte[] digest) {
            this.digest = digest;
        }

        public byte[] getDigest() {
            return digest;
        }

        @Override
        public boolean equals(@Nullable Object o) {
            if (o instanceof Digest) {
                Digest d = (Digest) o;
                return Arrays.equals(digest, d.digest);
            }
            return false;
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(digest);
        }
    }

    private static void dlog(String msg) {
        if (DEBUG) Log.d(TAG, msg);
    }

    public static class KeyGenParameters {
        public int keySize;
        public int algorithm;
        public BigInteger certificateSerial;
        public Date certificateNotBefore;
        public Date certificateNotAfter;
        public X500Name certificateSubject;

        public BigInteger rsaPublicExponent;
        public int ecCurve;
        public String ecCurveName;

        public List<Integer> purpose = new ArrayList<>();
        public List<Integer> digest = new ArrayList<>();
        public List<Integer> padding = new ArrayList<>();
        public List<Integer> rsaOaepMgfDigest = new ArrayList<>();

        public byte[] attestationChallenge;
        public byte[] brand;
        public byte[] device;
        public byte[] product;
        public byte[] manufacturer;
        public byte[] model;

        public int securityLevel;
        public boolean noAuthRequired;

        // Extra fields for response metadata
        public int osVersion = KeyboxAttestationUtils.getOsVersion();
        public int osPatchLevel = KeyboxAttestationUtils.getPatchLevel(false);
        public int vendorPatchLevel = KeyboxAttestationUtils.getPatchLevel(true);
        public int bootPatchLevel = KeyboxAttestationUtils.getPatchLevel(true);
        public long creationDateTime = System.currentTimeMillis();
        public int userId = UserHandle.myUserId();
        public int origin = KeyOrigin.GENERATED;

        public KeyGenParameters(KeyParameter[] params) {
            for (KeyParameter kp : params) {
                switch (kp.tag) {
                    case Tag.KEY_SIZE:
                        keySize = kp.value.getInteger();
                        break;
                    case Tag.ALGORITHM:
                        algorithm = kp.value.getAlgorithm();
                        break;
                    case Tag.CERTIFICATE_SERIAL:
                        certificateSerial = new BigInteger(kp.value.getBlob());
                        break;
                    case Tag.CERTIFICATE_NOT_BEFORE:
                        certificateNotBefore = new Date(kp.value.getDateTime());
                        break;
                    case Tag.CERTIFICATE_NOT_AFTER:
                        certificateNotAfter = new Date(kp.value.getDateTime());
                        break;
                    case Tag.CERTIFICATE_SUBJECT:
                        certificateSubject =
                                new X500Name(new X500Principal(kp.value.getBlob()).getName());
                        break;
                    case Tag.RSA_PUBLIC_EXPONENT:
                        rsaPublicExponent = BigInteger.valueOf(kp.value.getLongInteger());
                        break;
                    case Tag.EC_CURVE:
                        ecCurve = kp.value.getEcCurve();
                        ecCurveName = getEcCurveName(ecCurve);
                        break;
                    case Tag.PURPOSE:
                        purpose.add(kp.value.getKeyPurpose());
                        break;
                    case Tag.DIGEST:
                        digest.add(kp.value.getDigest());
                        break;
                    case Tag.PADDING:
                        padding.add(kp.value.getPaddingMode());
                        break;
                    case Tag.RSA_OAEP_MGF_DIGEST:
                        rsaOaepMgfDigest.add(kp.value.getDigest());
                        break;
                    case Tag.ATTESTATION_CHALLENGE:
                        attestationChallenge = kp.value.getBlob();
                        break;
                    case Tag.ATTESTATION_ID_BRAND:
                        brand = kp.value.getBlob();
                        break;
                    case Tag.ATTESTATION_ID_DEVICE:
                        device = kp.value.getBlob();
                        break;
                    case Tag.ATTESTATION_ID_PRODUCT:
                        product = kp.value.getBlob();
                        break;
                    case Tag.ATTESTATION_ID_MANUFACTURER:
                        manufacturer = kp.value.getBlob();
                        break;
                    case Tag.ATTESTATION_ID_MODEL:
                        model = kp.value.getBlob();
                        break;
                    case Tag.HARDWARE_TYPE:
                        securityLevel = kp.value.getSecurityLevel();
                        break;
                    case Tag.NO_AUTH_REQUIRED:
                        noAuthRequired = kp.value.getBoolValue();
                        break;
                }
            }
            if (ecCurveName == null) {
                switch (keySize) {
                    case 224: ecCurveName = "secp224r1"; break;
                    case 256: ecCurveName = "secp256r1"; break;
                    case 384: ecCurveName = "secp384r1"; break;
                    case 521: ecCurveName = "secp521r1"; break;
                    default: break;
                }
            }
        }

        private static String getEcCurveName(int curve) {
            switch (curve) {
                case EcCurve.CURVE_25519:
                    return "CURVE_25519";
                case EcCurve.P_224:
                    return "secp224r1";
                case EcCurve.P_256:
                    return "secp256r1";
                case EcCurve.P_384:
                    return "secp384r1";
                case EcCurve.P_521:
                    return "secp521r1";
                default:
                    throw new IllegalArgumentException("unknown curve");
            }
        }
    }
}
