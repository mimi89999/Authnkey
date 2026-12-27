package pl.lebihan.authnkey

import android.app.Application
import com.google.android.material.color.DynamicColors

class AuthnkeyApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        DynamicColors.applyToActivitiesIfAvailable(this)
    }
}
