package com.github.kr328.clash.design.preference

import android.content.Context
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import com.github.kr328.clash.core.model.ConfigurationOverride
import com.github.kr328.clash.design.R
import com.github.kr328.clash.design.dialog.requestModelTextInput
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.*
import kotlin.coroutines.resume
import kotlin.reflect.KMutableProperty0

interface TailscaleProxyListPreference : ClickablePreference {
    var placeholder: CharSequence?

    var list: List<ConfigurationOverride.TailscaleProxy>?
}

/**
 * A preference entry that edits a list of tailscale proxies stored in the
 * override `append-proxies`. Clicking opens a picker to add / edit / remove
 * nodes; each node's fields are collected via model text inputs so no custom
 * layout is required.
 */
fun PreferenceScreen.tailscaleProxyList(
    value: KMutableProperty0<List<ConfigurationOverride.TailscaleProxy>?>,
    @StringRes title: Int,
    @DrawableRes icon: Int? = null,
    @StringRes placeholder: Int? = null,
    configure: TailscaleProxyListPreference.() -> Unit = {},
): TailscaleProxyListPreference {
    val impl =
        object : TailscaleProxyListPreference, ClickablePreference by clickable(title, icon) {
            override var list: List<ConfigurationOverride.TailscaleProxy>? = null
                set(value) {
                    field = value
                    summary = when {
                        value == null -> this.placeholder
                        value.isEmpty() -> context.getString(R.string.empty)
                        else -> context.getString(R.string.format_elements, value.size)
                    }
                }
            override var placeholder: CharSequence? = null
        }

    if (placeholder != null) {
        impl.placeholder = context.getText(placeholder)
    }

    impl.configure()

    launch(Dispatchers.Main) {
        val v = withContext(Dispatchers.IO) {
            value.get()
        }

        impl.list = v

        impl.clicked {
            this@tailscaleProxyList.launch(Dispatchers.Main) {
                val newList = requestTailscaleProxyListEdit(
                    impl.list,
                    context,
                    impl.title
                )

                withContext(Dispatchers.IO) {
                    value.set(newList)
                }

                impl.list = newList
            }
        }
    }

    return impl
}

private suspend fun requestTailscaleProxyListEdit(
    initialValue: List<ConfigurationOverride.TailscaleProxy>?,
    context: Context,
    title: CharSequence,
): List<ConfigurationOverride.TailscaleProxy>? {
    val current = initialValue?.toMutableList() ?: mutableListOf()

    while (true) {
        val labels = if (current.isEmpty()) {
            arrayOf(context.getString(R.string.empty))
        } else {
            current.map { "${it.name}${tailscaleSummary(it)}" }.toTypedArray()
        }

        // index of the "Add" action among the options
        val addIndex = labels.size
        val options = labels + arrayOf(context.getString(R.string.add))

        val choice = context.requestSelectionItem(title, options)

        when {
            choice == null -> return initialValue // user cancelled
            choice == addIndex -> { // "Add" selected
                val created = requestTailscaleProxyFields(context, null)
                if (created != null) {
                    current.add(created)
                }
            }
            choice in 0 until addIndex -> { // existing item selected
                val target = current[choice]
                val action = context.requestSelectionItem(
                    target.name,
                    arrayOf(
                        context.getString(R.string.edit),
                        context.getString(R.string.delete)
                    )
                )
                when (action) {
                    0 -> {
                        val updated = requestTailscaleProxyFields(context, target)
                        if (updated != null) {
                            current[choice] = updated
                        }
                    }
                    1 -> current.removeAt(choice)
                }
            }
        }
    }
}

private fun tailscaleSummary(p: ConfigurationOverride.TailscaleProxy): String {
    val parts = mutableListOf<String>()
    p.hostname?.let { parts.add(it) }
    p.exitNode?.let { parts.add("exit: $it") }
    return if (parts.isEmpty()) "" else " (${parts.joinToString(", ")})"
}

private suspend fun requestTailscaleProxyFields(
    context: Context,
    initial: ConfigurationOverride.TailscaleProxy?,
): ConfigurationOverride.TailscaleProxy? {
    val p = initial ?: ConfigurationOverride.TailscaleProxy(name = "")

    // name is required
    val name = context.requestModelTextInput(
        initial = p.name,
        title = context.getString(R.string.tailscale_field_name),
        hint = context.getString(R.string.tailscale_field_name),
    )
    if (name.isBlank()) return null

    p.name = name
    p.hostname = context.requestOptionalText(
        initial = p.hostname,
        titleRes = R.string.tailscale_field_hostname
    )
    p.authKey = context.requestOptionalText(
        initial = p.authKey,
        titleRes = R.string.tailscale_field_auth_key
    )
    p.controlUrl = context.requestOptionalText(
        initial = p.controlUrl,
        titleRes = R.string.tailscale_field_control_url
    )
    p.stateDir = context.requestOptionalText(
        initial = p.stateDir,
        titleRes = R.string.tailscale_field_state_dir
    )
    p.exitNode = context.requestOptionalText(
        initial = p.exitNode,
        titleRes = R.string.tailscale_field_exit_node
    )

    return p
}

private suspend fun Context.requestOptionalText(
    initial: String?,
    @StringRes titleRes: Int,
): String? {
    val text = requestModelTextInput(
        initial = initial ?: "",
        title = getString(titleRes),
        hint = getString(titleRes),
    )
    return text.takeIf { it.isNotBlank() }
}

private suspend fun Context.requestSelectionItem(
    title: CharSequence,
    items: Array<String>,
): Int? {
    return suspendCancellableCoroutine { ctx ->
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(title)
            .setItems(items) { _, which -> ctx.resume(which) }
            .setOnDismissListener {
                if (!ctx.isCompleted) ctx.resume(null)
            }
            .show()

        ctx.invokeOnCancellation {
            dialog.dismiss()
        }
    }
}
