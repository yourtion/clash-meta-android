package com.github.kr328.clash.design.preference

import com.github.kr328.clash.common.compat.getDrawableCompat
import com.github.kr328.clash.core.model.ConfigurationOverride
import com.github.kr328.clash.design.R
import com.github.kr328.clash.design.adapter.EditableTextListAdapter
import com.github.kr328.clash.design.dialog.requestModelTextInput
import com.github.kr328.clash.design.databinding.PreferenceSwitchBinding
import com.github.kr328.clash.design.util.layoutInflater
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * A compound preference that toggles a Tailscale proxy-group plus the rules
 * routing tailnet traffic to it.
 *
 * User-facing controls: a master switch, the group name, a list of domain
 * suffixes and a list of IP CIDRs. Internally these are translated to and from
 * the override's [ConfigurationOverride.appendProxyGroups] and
 * [ConfigurationOverride.prependRules], which the kernel consumes via
 * patchAppendProxyGroups / patchPrependRules.
 *
 * State is kept locally and written back into [configuration] on every change,
 * so the activity's deferred patchOverride persists the latest translation.
 */
fun PreferenceScreen.tailscaleRouting(
    configuration: ConfigurationOverride,
    proxyNames: () -> List<String>,
) {
    val groupNameDefault = "Tailscale"

    // --- restore state from configuration ---
    val existingGroup = configuration.appendProxyGroups
        ?.firstOrNull { it.type == "select" && it.proxies.isNotEmpty() }
    val state = RoutingState(
        enabled = existingGroup != null,
        groupName = existingGroup?.name ?: groupNameDefault,
    )
    val (domains, ips) = splitRules(configuration.prependRules, state.groupName)
    state.domains.addAll(domains)
    state.ips.addAll(ips)

    val deps: MutableList<Preference> = mutableListOf()

    fun applyToConfiguration() {
        val names = proxyNames()
        if (!state.enabled || names.isEmpty()) {
            configuration.appendProxyGroups = null
            configuration.prependRules = null
            return
        }
        val group = ConfigurationOverride.TailscaleProxyGroup(
            name = state.groupName.ifBlank { groupNameDefault },
            proxies = names,
        )
        configuration.appendProxyGroups = listOf(group)

        val rules = buildList {
            state.domains.forEach { add("DOMAIN-SUFFIX,$it,${group.name}") }
            state.ips.forEach { add("IP-CIDR,$it,${group.name},no-resolve") }
        }
        configuration.prependRules = rules.ifEmpty { null }
    }

    fun syncDepsEnabled() {
        deps.forEach { it.enabled = state.enabled }
    }

    // --- master switch (manual binding to fully control state) ---
    val switchBinding = PreferenceSwitchBinding
        .inflate(context.layoutInflater, root, false)
    val switchPref = object : Preference {
        override val view: android.view.View = switchBinding.root
        override var enabled: Boolean
            get() = switchBinding.root.isEnabled
            set(value) {
                switchBinding.root.isEnabled = value
                switchBinding.root.alpha = if (value) 1.0f else 0.33f
            }
    }
    switchBinding.titleView.text = context.getString(R.string.tailscale_routing)
    switchBinding.summaryView.text = context.getString(R.string.tailscale_routing_summary)
    switchBinding.switchView.apply {
        isChecked = state.enabled
        switchBinding.root.setOnClickListener {
            isChecked = !isChecked
            state.enabled = isChecked
            launch(Dispatchers.Main) {
                applyToConfiguration()
                syncDepsEnabled()
            }
        }
    }
    addElement(switchPref)

    // --- group name (clickable) ---
    val groupPref = clickable(R.string.tailscale_group_name)
    groupPref.summary = state.groupName
    deps.add(groupPref)
    groupPref.clicked {
        launch(Dispatchers.Main) {
            val input = context.requestModelTextInput(
                initial = state.groupName,
                title = context.getString(R.string.tailscale_group_name),
            )
            state.groupName = input.ifBlank { groupNameDefault }
            groupPref.summary = state.groupName
            applyToConfiguration()
        }
    }

    // --- domain suffixes (clickable -> editable list overlay) ---
    val domainsPref = clickable(R.string.tailscale_domain_suffixes)
    domainsPref.summary = state.domains.joinDomains()
    deps.add(domainsPref)
    domainsPref.clicked {
        launch(Dispatchers.Main) {
            val result = context.requestStringListEdit(
                state.domains.toMutableList(),
                context.getString(R.string.tailscale_domain_suffixes),
            )
            if (result != null) {
                state.domains.clear()
                state.domains.addAll(result)
                domainsPref.summary = state.domains.joinDomains()
                applyToConfiguration()
            }
        }
    }

    // --- IP CIDRs (clickable -> editable list overlay) ---
    val ipsPref = clickable(R.string.tailscale_ip_cidrs)
    ipsPref.summary = state.ips.joinDomains()
    deps.add(ipsPref)
    ipsPref.clicked {
        launch(Dispatchers.Main) {
            val result = context.requestStringListEdit(
                state.ips.toMutableList(),
                context.getString(R.string.tailscale_ip_cidrs),
            )
            if (result != null) {
                state.ips.clear()
                state.ips.addAll(result)
                ipsPref.summary = state.ips.joinDomains()
                applyToConfiguration()
            }
        }
    }

    syncDepsEnabled()
}

private class RoutingState(
    var enabled: Boolean,
    var groupName: String,
) {
    val domains: MutableList<String> = mutableListOf()
    val ips: MutableList<String> = mutableListOf()
}

private fun List<String>.joinDomains(): CharSequence =
    if (isEmpty()) "" else joinToString(", ")

private fun splitRules(
    rules: List<String>?,
    groupName: String,
): Pair<List<String>, List<String>> {
    val domains = mutableListOf<String>()
    val ips = mutableListOf<String>()
    rules?.forEach { raw ->
        val parts = raw.split(",")
        if (parts.size < 3) return@forEach
        val type = parts[0].trim()
        val value = parts[1].trim()
        val target = parts[2].trim()
        if (target != groupName) return@forEach
        when (type) {
            "DOMAIN-SUFFIX" -> domains.add(value)
            "IP-CIDR", "IP-CIDR6" -> ips.add(value)
        }
    }
    return domains to ips
}

/**
 * Open the editable-list overlay (the same full-screen picker used by
 * editableTextList) and return the edited list, or null on cancel/reset.
 */
private suspend fun android.content.Context.requestStringListEdit(
    initial: MutableList<String>,
    title: CharSequence,
): List<String>? {
    val adapter = EditableTextListAdapter(this, initial, TextAdapter.String)
    val result = requestEditableListOverlay(this, adapter, title) {
        val text = requestModelTextInput(
            initial = "",
            title = title,
            hint = title,
        )
        if (text.isNotBlank()) {
            adapter.addElement(text)
        }
    }
    return when (result) {
        EditableListOverlayResult.Cancel -> null
        EditableListOverlayResult.Apply -> adapter.values
        EditableListOverlayResult.Reset -> emptyList()
    }
}
