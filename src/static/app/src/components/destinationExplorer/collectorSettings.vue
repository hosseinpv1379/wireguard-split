<script setup>
import {computed, ref, watch} from "vue";
import {fetchPost} from "@/utilities/fetch.js";
import {useExplorerText} from "./text.js";

const {t, size, localTime} = useExplorerText();
const props = defineProps({status: Object});
const emit = defineEmits(["status", "clear", "dns-cleared"]);
const fields = ["enabled", "hours", "flushSeconds", "retentionDays", "maxRows", "enrich"];
const settings = ref(null);
const dnsSettings = ref(null);
const editing = ref(false);
const busy = ref(false);
const error = ref("");
const clientSearch = ref("");
const clientKey = client => JSON.stringify([client.ingress, client.peer]);
watch(() => props.status, status => {
	if (!status || editing.value) return;
	settings.value = Object.fromEntries(fields.map(key => [key, status.settings[key]]));
	settings.value.excluded = status.settings.excluded.map(item => JSON.stringify(item));
	if (status.dns) {
		const dns = status.dns.settings;
		dnsSettings.value = {...dns, interfaces: [...dns.interfaces], excluded: dns.excluded.map(item => JSON.stringify(item))};
	}
}, {immediate: true});
const dnsClients = computed(() => {
	const known = new Map((props.status?.clients ?? []).map(client => [clientKey(client), client]));
	for (const [ingress, peer] of props.status?.dns?.settings.excluded ?? []) {
		const client = {ingress, peer, name: "Unavailable peer"};
		if (!known.has(clientKey(client))) known.set(clientKey(client), client);
	}
	return [...known.values()].filter(client => `${client.name} ${client.ingress} ${client.peer}`.toLowerCase()
		.includes(clientSearch.value.trim().toLowerCase()));
});
const visibleClients = computed(() => (props.status?.clients ?? []).filter(client =>
	`${client.name} ${client.ingress}`.toLowerCase().includes(clientSearch.value.trim().toLowerCase())));

async function save(action, data, event) {
	if (busy.value) return;
	busy.value = true;
	error.value = "";
	try {
		await fetchPost(`/api/collectedDestinations/${action}`, data, result => {
			if (!result.status) {
				error.value = result.message;
				return;
			}
			if (event === "status") editing.value = false;
			emit(event);
		});
	} finally {
		busy.value = false;
	}
}

function saveSettings() {
	return save("settings", {...settings.value, excluded: settings.value.excluded.map(item => JSON.parse(item))}, "status");
}

function saveDNSSettings() {
	return save("dnsSettings", {...dnsSettings.value, excluded: dnsSettings.value.excluded.map(item => JSON.parse(item))}, "status");
}

function clearData() {
	if (window.confirm(t("Permanently delete all collected destination data and gaming sessions?"))) {
		return save("clear", {confirm: true}, "clear");
	}
}

function clearDomains() {
	if (window.confirm(t("Permanently delete all recorded domain mappings?"))) {
		return save("clearDomains", {confirm: true}, "dns-cleared");
	}
}
</script>

<template>
	<div v-if="error" class="alert alert-danger" role="alert">{{ error }}</div>
		<div v-if="status" class="card card-body mb-3">
			<div class="d-flex flex-wrap gap-3 align-items-center">
				<strong :class="status.running ? 'text-success' : 'text-body-secondary'">{{ status.running ? t('Running') : t('Stopped') }}</strong>
				<span v-if="status.running">{{ status.accounting ? t('Accounting on') : t('Connection counts only') }}</span>
				<span>{{ t('Last flush') }} {{ localTime(status.lastFlush) }}</span>
				<span>{{ status.rows.toLocaleString() }} {{ t('rows') }} · {{ status.sizeEstimated ? '~' : '' }}{{ size(status.sizeBytes) }}</span>
				<span v-if="status.settings.expires">{{ t('Stops') }} {{ localTime(status.settings.expires) }}</span>
				<button class="btn btn-sm btn-outline-secondary ms-auto" @click="editing = !editing">{{ t("Collector settings") }}</button>
			</div>
			<p v-if="status.error" class="text-danger mb-0 mt-2">{{ status.error }}</p>
			<div v-if="status.dns?.settings.resolver" class="mt-2">
				<p v-if="status.dns.error" class="text-warning-emphasis mb-1">{{ status.dns.error }}</p>
				<p v-if="Object.keys(status.dns.listeners).length" class="mb-1">
					{{ t("Configure the DNS address manually on the client and keep this resolver enabled while the client uses it.") }}
				</p>
				<div v-for="(addresses, name) in status.dns.listeners" :key="name">
					<strong>{{ name }}</strong> · <code>{{ addresses.join(', ') }}</code>
				</div>
				<small>{{ t("Tunnel DNS skips DoH, DoT and other DNS resolvers.") }}</small>
			</div>
			<p v-if="status.warning" class="text-warning-emphasis mb-0 mt-2">{{ status.warning }}</p>
			<p v-if="status.lostEvents" class="text-warning-emphasis mb-0 mt-2">
				{{ status.lostEvents }} conntrack buffer overflows detected. Totals may be incomplete.
			</p>
			<p v-if="status.expiredAttribution" class="text-warning-emphasis mb-0 mt-2">
				The active-flow limit was reached. The oldest flows may lack byte and packet totals.
			</p>
		</div>

		<form v-if="editing && settings" class="card card-body mb-3" @submit.prevent="saveSettings">
			<div class="row g-3">
				<label class="col-md-3">
					<input v-model="settings.enabled" type="checkbox" class="form-check-input me-2"> {{ t('Enable collector') }}
				</label>
				<label class="col-md-3">{{ t('Collect for (hours, 0 for continuous)') }}
					<input v-model.number="settings.hours" type="number" min="0" max="720" required class="form-control">
				</label>
				<label class="col-md-2">{{ t('Retention (days)') }}
					<input v-model.number="settings.retentionDays" type="number" min="1" max="90" required class="form-control">
				</label>
				<label class="col-md-2">{{ t('Flush (seconds)') }}
					<input v-model.number="settings.flushSeconds" type="number" min="5" max="600" required class="form-control">
				</label>
				<label class="col-md-2">{{ t('Maximum rows') }}
					<input v-model.number="settings.maxRows" type="number" min="100" max="250000" required class="form-control">
				</label>
				<label class="col-12">
					<input v-model="settings.enrich" type="checkbox" class="form-check-input me-2"> {{ t('Show cached DNS and local GeoIP information') }}
				</label>
				<fieldset class="col-12">
					<legend class="fs-6">{{ t('Excluded clients') }}</legend>
					<input v-model="clientSearch" type="search" class="form-control mb-2" :placeholder="t('Find a client')" aria-label="Find a client to exclude">
					<div class="border rounded overflow-auto p-2" style="max-height: 9rem">
						<label v-for="client in visibleClients" :key="clientKey(client)" class="d-block">
							<input v-model="settings.excluded" type="checkbox" class="form-check-input me-2" :value="clientKey(client)">
							{{ client.name }} ({{ client.ingress }})
						</label>
						<span v-if="!visibleClients.length" class="text-body-secondary">{{ t('No matching clients.') }}</span>
					</div>
				</fieldset>
			</div>
			<div class="d-flex flex-wrap gap-2 mt-3">
				<button class="btn btn-primary" :disabled="busy" type="submit">{{ t("Save settings") }}</button>
				<button class="btn btn-outline-danger ms-auto" :disabled="busy" type="button" @click="clearData">{{ t("Delete all collected data") }}</button>
			</div>
		</form>

		<form v-if="editing && dnsSettings" class="card card-body mb-3" @submit.prevent="saveDNSSettings">
			<h3 class="h6">{{ t("Tunnel DNS and domain logging") }}</h3>
			<p class="text-body-secondary">
				{{ t("DNS logging can show which services a client uses. Exclude clients whose DNS activity should stay private.") }}
				{{ t("Tunnel DNS skips DoH, DoT and other DNS resolvers.") }}
			</p>
			<div class="row g-3">
				<label class="col-md-4">
					<input v-model="dnsSettings.resolver" class="form-check-input me-2" type="checkbox"
						@change="!dnsSettings.resolver && (dnsSettings.enabled = false)"> {{ t('Enable tunnel DNS resolver') }}
				</label>
				<label class="col-md-4">
					<input v-model="dnsSettings.enabled" class="form-check-input me-2" type="checkbox" :disabled="!dnsSettings.resolver"> {{ t('Log resolved domains') }}
				</label>
				<label class="col-md-4">{{ t('Domain retention (days)') }}
					<input v-model.number="dnsSettings.retentionDays" type="number" min="1" max="90" required class="form-control">
				</label>
				<fieldset class="col-md-6">
					<legend class="fs-6">{{ t('Client interfaces serving DNS') }}</legend>
					<label v-for="name in status?.dns?.interfaces" :key="name" class="d-block">
						<input v-model="dnsSettings.interfaces" :value="name" type="checkbox" class="form-check-input me-2">{{ name }}
					</label>
					<span v-if="!status?.dns?.interfaces.length" class="text-body-secondary">{{ t('No managed interfaces.') }}</span>
				</fieldset>
				<fieldset class="col-md-6">
					<legend class="fs-6">{{ t('Clients excluded from DNS logging') }}</legend>
					<input v-model="clientSearch" type="search" class="form-control mb-2"
						:placeholder="t('Find a client')" aria-label="Find a client to exclude from DNS logging">
					<div class="border rounded overflow-auto p-2" style="max-height: 9rem">
						<label v-for="client in dnsClients" :key="clientKey(client)" class="d-block">
							<input v-model="dnsSettings.excluded" :value="clientKey(client)" type="checkbox" class="form-check-input me-2">
							{{ client.name }} ({{ client.ingress }})
						</label>
						<span v-if="!dnsClients.length" class="text-body-secondary">{{ t('No matching clients.') }}</span>
					</div>
				</fieldset>
			</div>
			<div class="d-flex flex-wrap gap-2 mt-3">
				<button class="btn btn-primary" :disabled="busy || (dnsSettings.resolver && !dnsSettings.interfaces.length)">{{ t("Save DNS settings") }}</button>
				<button class="btn btn-outline-danger ms-auto" type="button" :disabled="busy" @click="clearDomains">{{ t("Delete all domain data") }}</button>
			</div>
		</form>

</template>
