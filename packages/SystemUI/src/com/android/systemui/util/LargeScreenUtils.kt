package com.android.systemui.util

import android.content.Context
import android.content.res.Configuration
import android.content.res.Resources
import android.os.UserHandle
import android.provider.Settings
import com.android.systemui.R

object LargeScreenUtils {

    /**
     * Returns true if the device should use the split notification shade, based on orientation and
     * screen width.
     */
    @JvmStatic
    fun shouldUseSplitNotificationShade(context: Context): Boolean {
        // The Ashes on Fire toggle is for wide layouts; the split shade does not make sense in
        // portrait on a phone, so only honour it in landscape.
        val landscape = context.resources.configuration.orientation ==
                Configuration.ORIENTATION_LANDSCAPE
        val enabled = Settings.System.getIntForUser(context.contentResolver,
                Settings.System.QS_SPLIT_SHADE, 0, UserHandle.USER_CURRENT) != 0
        return (enabled && landscape) || context.resources.getBoolean(
                R.bool.config_use_split_notification_shade)
    }

    /**
     * Returns true if split shade is active but the split-tuned resources are not available.
     *
     * AOSP only enables split shade through [R.bool.config_use_split_notification_shade], which is
     * true only in values-sw600dp-land and values-sw720dp-land, and only those folders carry the
     * split layout values it tuned. A phone therefore runs the tablet-only split layout with phone
     * values that assume a full-width shade. When this returns true (the user toggle in landscape
     * on a phone) those values are corrected in code.
     */
    @JvmStatic
    fun useSplitShadePhoneValues(context: Context): Boolean {
        return shouldUseSplitNotificationShade(context) && !context.resources.getBoolean(
                R.bool.config_use_split_notification_shade)
    }

    /**
     * Returns true if we should use large screen shade header:
     * [com.android.systemui.statusbar.phone.LargeScreenShadeHeaderController]
     * That should be true when we have enough horizontal space to show all info in one row.
     */
    @JvmStatic
    fun shouldUseLargeScreenShadeHeader(resources: Resources): Boolean {
        return resources.getBoolean(R.bool.config_use_large_screen_shade_header)
    }
}