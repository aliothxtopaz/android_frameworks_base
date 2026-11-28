package com.android.systemui.util

import android.content.Context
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
        // A user toggle in Ashes on Fire can force the split shade on phones, which do not
        // enable it through resources. Zero keeps the resource-defined behaviour.
        val enabled = Settings.System.getIntForUser(context.contentResolver,
                Settings.System.QS_SPLIT_SHADE, 0, UserHandle.USER_CURRENT) != 0
        return enabled || context.resources.getBoolean(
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