package pl.lebihan.authnkey

import androidx.activity.ComponentDialog
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner

/**
 * Dismisses the dialog when [owner] is destroyed, for example on rotation.
 * Otherwise its window outlives the activity and Android logs WindowLeaked.
 */
fun <T : ComponentDialog> T.dismissOnDestroy(owner: LifecycleOwner): T = apply {
    val observer = LifecycleEventObserver { _, event ->
        if (event == Lifecycle.Event.ON_DESTROY) dismiss()
    }
    owner.lifecycle.addObserver(observer)

    // Don't keep closed dialogs, and any PIN typed in them, until the owner is destroyed
    lifecycle.addObserver(LifecycleEventObserver { _, event ->
        if (event == Lifecycle.Event.ON_DESTROY) owner.lifecycle.removeObserver(observer)
    })
}
