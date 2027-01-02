package pl.lebihan.authnkey

import android.app.Application
import com.google.android.material.color.DynamicColors
import com.google.android.material.color.DynamicColorsOptions
import com.google.android.material.color.HarmonizedColors
import com.google.android.material.color.HarmonizedColorsOptions

class AuthnkeyApplication : Application() {
    override fun onCreate() {
        super.onCreate()

        val harmonizedColorsOptions = HarmonizedColorsOptions.Builder()
            .setColorResourceIds(
                intArrayOf(
                    R.color.provider_enabled_background,
                    R.color.provider_enabled_text,
                    R.color.provider_not_enabled_background,
                    R.color.provider_not_enabled_text,
                    R.color.provider_not_supported_background,
                    R.color.provider_not_supported_text,
                    R.color.hint_background,
                    R.color.hint_text,
                    R.color.warning_container
                )
            )
            .build()

        val dynamicColorsOptions = DynamicColorsOptions.Builder()
            .setOnAppliedCallback { activity ->
                HarmonizedColors.applyToContextIfAvailable(activity, harmonizedColorsOptions)
            }
            .build()

        DynamicColors.applyToActivitiesIfAvailable(this, dynamicColorsOptions)
    }
}
