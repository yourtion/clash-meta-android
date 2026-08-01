package com.github.kr328.clash.core.model

import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Translates a flat [ConfigurationOverride.Tailscale] (UI-facing single-node
 * fields) to/from the three JSON keys the kernel consumes:
 *
 *  - `append-proxies`: a one-element array describing the tailscale proxy node
 *    (only when a name is set).
 *  - `append-proxy-groups`: a one-element select group referencing the node,
 *    only when routingEnabled is true.
 *  - `prepend-rules`: DOMAIN-SUFFIX / IP-CIDR rules pointing at the group,
 *    only when routingEnabled is true.
 *
 * Empty/`all-default` Tailscale serializes to an empty object so existing
 * overrides without tailscale stay untouched.
 */
object TailscaleSerializer : KSerializer<ConfigurationOverride.Tailscale> {
    override val descriptor: SerialDescriptor =
        buildClassSerialDescriptor("Tailscale")

    override fun serialize(encoder: Encoder, value: ConfigurationOverride.Tailscale) {
        require(encoder is JsonEncoder)
        val map = linkedMapOf<String, JsonArray>()

        // append-proxies: only emit when the node has a name
        if (!value.name.isNullOrBlank()) {
            val proxy = buildJsonObject {
                put("name", JsonPrimitive(value.name))
                put("type", JsonPrimitive("tailscale"))
                value.hostname?.let { put("hostname", JsonPrimitive(it)) }
                value.authKey?.let { put("auth-key", JsonPrimitive(it)) }
                value.controlUrl?.let { put("control-url", JsonPrimitive(it)) }
                value.stateDir?.let { put("state-dir", JsonPrimitive(it)) }
                value.exitNode?.let { put("exit-node", JsonPrimitive(it)) }
            }
            map["append-proxies"] = buildJsonArray { add(proxy) }
        }

        // append-proxy-groups + prepend-rules: only when routing is enabled
        if (value.routingEnabled && !value.name.isNullOrBlank()) {
            val groupName = value.groupName?.takeIf { it.isNotBlank() } ?: "Tailscale"
            val group = buildJsonObject {
                put("name", JsonPrimitive(groupName))
                put("type", JsonPrimitive("select"))
                put(
                    "proxies",
                    buildJsonArray { add(JsonPrimitive(value.name)) }
                )
            }
            map["append-proxy-groups"] = buildJsonArray { add(group) }

            // Tailscale allocates node IPs from the CGNAT range 100.64.0.0/10,
            // which is the same for every tailnet. Default to it when the user
            // has not configured custom IP CIDRs so tailnet IPs just work.
            val effectiveIps = value.ipCidrs?.takeIf { it.isNotEmpty() }
                ?: listOf("100.64.0.0/10")

            val rules = buildJsonArray {
                value.domainSuffixes?.forEach {
                    add(JsonPrimitive("DOMAIN-SUFFIX,$it,$groupName"))
                }
                effectiveIps.forEach {
                    add(JsonPrimitive("IP-CIDR,$it,$groupName,no-resolve"))
                }
            }
            if (rules.size > 0) {
                map["prepend-rules"] = rules
            }
        }

        encoder.encodeJsonElement(JsonObject(map))
    }

    override fun deserialize(decoder: Decoder): ConfigurationOverride.Tailscale {
        require(decoder is JsonDecoder)
        val obj = decoder.decodeJsonElement().jsonObject

        val proxy = obj["append-proxies"]?.jsonArray?.firstOrNull()?.jsonObject
        val group = obj["append-proxy-groups"]?.jsonArray?.firstOrNull()?.jsonObject
        val rules = obj["prepend-rules"]?.jsonArray

        val groupName = group?.get("name")?.jsonPrimitive?.contentOrNull
        val domains = mutableListOf<String>()
        val ips = mutableListOf<String>()
        rules?.forEach { el ->
            val parts = el.jsonPrimitive.content.split(",")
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

        return ConfigurationOverride.Tailscale(
            name = proxy?.get("name")?.jsonPrimitive?.contentOrNull,
            hostname = proxy?.get("hostname")?.jsonPrimitive?.contentOrNull,
            authKey = proxy?.get("auth-key")?.jsonPrimitive?.contentOrNull,
            controlUrl = proxy?.get("control-url")?.jsonPrimitive?.contentOrNull,
            stateDir = proxy?.get("state-dir")?.jsonPrimitive?.contentOrNull,
            exitNode = proxy?.get("exit-node")?.jsonPrimitive?.contentOrNull,
            routingEnabled = group != null,
            groupName = groupName,
            domainSuffixes = domains,
            ipCidrs = ips,
        )
    }
}
