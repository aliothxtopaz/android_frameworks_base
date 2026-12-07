/*
 * Copyright (C) 2026 The PenguinOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

package com.android.internal.util.custom;

import android.util.Log;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Objects;

/**
 * Writes static fields such as {@code Build.MODEL} for the spoofing code.
 *
 * ART rejects {@link Field#set} on {@code static final} fields even after
 * {@code setAccessible(true)}, so a plain reflective write throws
 * {@link IllegalAccessException}. This falls back to {@code sun.misc.Unsafe} at the field's
 * offset, the same way PlayIntegritySpoofService does, and checks that the value stuck.
 *
 * @hide
 */
public final class StaticFieldWriter {
    private static final String TAG = "StaticFieldWriter";

    private static final Object sLock = new Object();
    private static boolean sLookedUp;
    private static Object sUnsafe;
    private static Method sPutObject;
    private static Method sPutInt;
    private static Method sPutLong;
    private static Method sPutBoolean;
    private static Field sFieldOffset;
    private static Method sFieldGetOffset;

    private StaticFieldWriter() {}

    /**
     * Sets a static field, falling back to Unsafe when ART refuses the reflective write.
     *
     * @throws Exception if the field cannot be written or the write did not stick
     */
    public static void set(Field field, Object value) throws Exception {
        if (!Modifier.isStatic(field.getModifiers())) {
            throw new IllegalArgumentException(field.getName() + " is not static");
        }
        field.setAccessible(true);
        try {
            try {
                field.set(null, value);
            } catch (IllegalAccessException e) {
                putViaUnsafe(field, value);
            }
            final Object now = field.get(null);
            if (!Objects.equals(now, value)) {
                throw new IllegalStateException("write to " + field.getName()
                        + " did not stick (still " + now + ")");
            }
        } finally {
            field.setAccessible(false);
        }
    }

    private static void putViaUnsafe(Field field, Object value)
            throws ReflectiveOperationException {
        if (!init()) {
            throw new IllegalStateException("Unsafe fallback unavailable");
        }
        final Object base = field.getDeclaringClass();
        final long offset = sFieldOffset != null
                ? ((Number) sFieldOffset.get(field)).longValue()
                : ((Number) sFieldGetOffset.invoke(field)).longValue();
        final Class<?> type = field.getType();
        if (!type.isPrimitive()) {
            sPutObject.invoke(sUnsafe, base, offset, value);
        } else if (type == int.class) {
            sPutInt.invoke(sUnsafe, base, offset, ((Number) value).intValue());
        } else if (type == long.class) {
            sPutLong.invoke(sUnsafe, base, offset, ((Number) value).longValue());
        } else if (type == boolean.class && sPutBoolean != null) {
            sPutBoolean.invoke(sUnsafe, base, offset, (Boolean) value);
        } else {
            throw new IllegalArgumentException("Unsupported static type " + type);
        }
    }

    private static boolean init() {
        synchronized (sLock) {
            if (sLookedUp) {
                return sUnsafe != null && (sFieldOffset != null || sFieldGetOffset != null);
            }
            sLookedUp = true;
            try {
                final Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
                Object unsafe = null;
                for (String name : new String[] { "theUnsafe", "THE_ONE" }) {
                    try {
                        final Field f = unsafeClass.getDeclaredField(name);
                        f.setAccessible(true);
                        unsafe = f.get(null);
                        if (unsafe != null) break;
                    } catch (Throwable ignored) {
                    }
                }
                if (unsafe == null) {
                    try {
                        unsafe = unsafeClass.getMethod("getUnsafe").invoke(null);
                    } catch (Throwable ignored) {
                    }
                }
                if (unsafe == null) {
                    Log.w(TAG, "sun.misc.Unsafe instance unavailable");
                    return false;
                }
                sPutObject = unsafeClass.getMethod("putObject",
                        Object.class, long.class, Object.class);
                sPutInt = unsafeClass.getMethod("putInt", Object.class, long.class, int.class);
                sPutLong = unsafeClass.getMethod("putLong", Object.class, long.class, long.class);
                try {
                    sPutBoolean = unsafeClass.getMethod("putBoolean",
                            Object.class, long.class, boolean.class);
                } catch (NoSuchMethodException ignored) {
                }
                sUnsafe = unsafe;
            } catch (Throwable t) {
                Log.w(TAG, "Failed to resolve sun.misc.Unsafe: " + t);
                sUnsafe = null;
                return false;
            }
            try {
                final Field f = Field.class.getDeclaredField("offset");
                f.setAccessible(true);
                sFieldOffset = f;
            } catch (Throwable ignored) {
            }
            if (sFieldOffset == null) {
                try {
                    final Method m = Field.class.getDeclaredMethod("getOffset");
                    m.setAccessible(true);
                    sFieldGetOffset = m;
                } catch (Throwable ignored) {
                }
            }
            if (sFieldOffset == null && sFieldGetOffset == null) {
                Log.w(TAG, "Unable to resolve java.lang.reflect.Field offset");
                return false;
            }
            return true;
        }
    }
}
