<script setup>
import {computed, onMounted, onUnmounted, ref, watch} from "vue";
import {useRoute, useRouter} from "vue-router";
import {fetchGet, fetchPost} from "@/utilities/fetch.js";
import SplitTunnelTagPicker from "@/components/configurationComponents/splitTunnelTagPicker.vue";
import LocaleText from "@/components/text/localeText.vue";

const endpoint = "/api/collectedDestinations";
const route = useRoute();
const router = useRouter();
const sessionId = computed(() => typeof route.query.session === "string" ? route.query.session : "");
const gamingSession = ref(null);
const sessionPaths = ref([]);
const settingsFields = ["enabled", "hours", "flushSeconds", "retentionDays", "maxRows", "enrich"];
const status = ref(null);
const settings = ref(null);
const dnsSettings = ref(null);
const editing = ref(false);
const filters = ref({client: "", recentHours: 0, protocol: "", path: "", portFrom: "", portTo: "", minTraffic: 0,
	minConnections: 0, uncovered: false, group: "ip", sort: "traffic", from: "", until: "", domain: ""});
const applied = ref({});
const rows = ref([]);
const total = ref(0);
const page = ref(1);
const selected = ref(new Map());
const message = ref("");
const error = ref("");
const busy = ref(false);
const rule = ref(null);
const ruleDomain = ref("");
const split = ref({rules: [], interfaces: {}, tags: []});
const tagSelection = ref("");
const tagDraft = ref({});
const clientSearch = ref("");
let timer;
let polling = false;

const clientKey = client => JSON.stringify([client.ingress, client.peer]);
const rowKey = row => JSON.stringify([row.destination, row.protocol, row.port]);
const selectedDestinations = computed(() => [...new Set(selected.value.values())]);
const dnsClients = computed(() => {
	const known = new Map((status.value?.clients ?? []).map(client => [clientKey(client), client]));
	for (const [ingress, peer] of status.value?.dns?.settings.excluded ?? []) {
		const client = {ingress, peer, name: "Unavailable peer"};
		if (!known.has(clientKey(client))) known.set(clientKey(client), client);
	}
	return [...known.values()].filter(client => `${client.name} ${client.ingress} ${client.peer}`.toLowerCase()
		.includes(clientSearch.value.trim().toLowerCase()));
});
const visibleClients = computed(() => (status.value?.clients ?? []).filter(client =>
	`${client.name} ${client.ingress}`.toLowerCase().includes(clientSearch.value.trim().toLowerCase())));
const ingressOptions = computed(() => Object.keys(split.value.interfaces).filter(name => split.value.interfaces[name].managed));
const targetOptions = computed(() => Object.keys(split.value.interfaces).filter(name => name !== rule.value?.ingress));
const rulePeers = computed(() => Object.values(split.value.interfaces[rule.value?.ingress]?.peers ?? {}));
const observedPaths = computed(() => sessionId.value ? sessionPaths.value : status.value?.observedPaths ?? []);
const byDomain = computed(() => applied.value.group === "domain");
const pages = computed(() => Math.max(1, Math.ceil(total.value / 50)));

function localTime(value) {
	return value ? new Date(value * 1000).toLocaleString() : "—";
}

function size(value) {
	if (value === undefined || value === null) return "—";
	if (value < 1024) return `${value} B`;
	const unit = Math.min(Math.floor(Math.log(value) / Math.log(1024)), 4);
	return `${(value / 1024 ** unit).toFixed(1)} ${["B", "KiB", "MiB", "GiB", "TiB"][unit]}`;
}

async function refreshStatus() {
	if (polling) return;
	polling = true;
	try {
		await fetchGet(`${endpoint}/status`, {}, result => {
			if (!result.status) {
				error.value = result.message;
				return;
			}
			status.value = result.data;
			if (!editing.value) {
				settings.value = Object.fromEntries(settingsFields.map(key => [key, result.data.settings[key]]));
				if (result.data.dns) {
					const dns = result.data.dns.settings;
					dnsSettings.value = {...dns, interfaces: [...dns.interfaces], excluded: dns.excluded.map(item => JSON.stringify(item))};
				}
				const known = new Set(result.data.clients.map(clientKey));
				settings.value.excluded = result.data.settings.excluded.map(item => JSON.stringify(item)).filter(key => known.has(key));
			}
		});
	} finally {
		polling = false;
	}
}

async function post(action, data, onSuccess) {
	if (busy.value) return;
	busy.value = true;
	message.value = "";
	error.value = "";
	try {
		await fetchPost(`${endpoint}/${action}`, data, result => {
			if (result.status) onSuccess(result.data);
			else error.value = result.message;
		});
	} finally {
		busy.value = false;
	}
}

async function load(newPage = 1) {
	if (busy.value) return;
	const session = sessionId.value;
	await post("list", {filters: applied.value, page: newPage, ...(session ? {session} : {})}, data => {
		if (session !== sessionId.value) return;
		rows.value = data.rows;
		total.value = data.total;
		page.value = newPage;
		gamingSession.value = data.session ?? null;
		sessionPaths.value = data.sessionPaths ?? [];
	});
	if (session !== sessionId.value) await load();
}

function applyFilters() {
	const portFrom = filters.value.portFrom === "" ? null : Number(filters.value.portFrom);
	const portTo = filters.value.portTo === "" ? null : Number(filters.value.portTo);
	if (portFrom !== null && portTo !== null && portFrom > portTo) {
		error.value = "The first port must be less than or equal to the last port.";
		return;
	}
	applied.value = {...filters.value,
		client: !sessionId.value && filters.value.client ? JSON.parse(filters.value.client) : null,
		recentHours: sessionId.value ? 0 : Number(filters.value.recentHours),
		minTraffic: Number(filters.value.minTraffic),
		minConnections: Number(filters.value.minConnections),
		portFrom,
		portTo,
		from: !sessionId.value && filters.value.from ? Math.floor(new Date(filters.value.from).getTime() / 1000) : 0,
		until: !sessionId.value && filters.value.until ? Math.floor(new Date(filters.value.until).getTime() / 1000) : 0
	};
	selected.value.clear();
	return load();
}

function selectRow(row, checked) {
	if (checked) selected.value.set(rowKey(row), row.destination);
	else selected.value.delete(rowKey(row));
}

async function saveSettings() {
	await post("settings", {...settings.value, excluded: settings.value.excluded.map(item => JSON.parse(item))}, () => {
		editing.value = false;
		message.value = "Collector settings saved.";
	});
	await refreshStatus();
}

async function saveDNSSettings() {
	await post("dnsSettings", {...dnsSettings.value, excluded: dnsSettings.value.excluded.map(item => JSON.parse(item))}, () => {
		editing.value = false;
		message.value = "DNS settings saved.";
	});
	await refreshStatus();
}

async function clearDomains() {
	if (!window.confirm("Permanently delete all recorded domain mappings? New answers can be saved if logging stays enabled.")) return;
	let cleared = false;
	await post("clearDomains", {confirm: true}, () => {
		cleared = true;
		selected.value.clear();
		rule.value = null;
		rows.value = [];
		total.value = 0;
	});
	if (cleared) {
		await load();
		if (!error.value) message.value = "Recorded domain mappings deleted.";
	}
}

async function clearData() {
	if (!window.confirm("Permanently delete all collected destination data and gaming sessions?")) return;
	await post("clear", {confirm: true}, () => {
		selected.value.clear();
		rows.value = [];
		total.value = 0;
		page.value = 1;
		message.value = "Collected data deleted.";
		if (sessionId.value) router.replace({name: "Collected Destinations"});
	});
	await refreshStatus();
}

function download(format) {
	const session = sessionId.value;
	return post("export", {filters: applied.value, format, ...(session ? {session} : {})}, data => {
		const url = URL.createObjectURL(new Blob([data], {type: format === "csv" ? "text/csv" : "text/plain"}));
		const link = document.createElement("a");
		link.href = url;
		link.download = `${session ? 'gaming-session' : 'collected-destinations'}.${format}`;
		link.click();
		setTimeout(() => URL.revokeObjectURL(url), 1000);
	});
}

async function chooseRule(domain = "") {
	await fetchGet("/api/splitTunnelRules", {}, result => {
		if (!result.status) {
			error.value = result.message;
			return;
		}
		split.value = result.data;
		ruleDomain.value = domain;
		tagSelection.value = "";
		tagDraft.value = {name: "", color: "", note: ""};
		const session = gamingSession.value;
		const ingress = session?.ingress ?? applied.value.client?.[0] ?? ingressOptions.value[0] ?? "";
		const peers = session && split.value.interfaces[ingress]?.peers?.[session.peer] ? [session.peer] : [];
		rule.value = {existing: "", ingress, target: "", scope: session ? "selected" : "all", peers, enabled: true, note: ""};
	});
}

function saveRule() {
	const {existing, ...fields} = rule.value;
	const values = existing ? {existing} : fields;
	const tag = {};
	if (tagSelection.value === "new") {
		tag.new_tag = {...tagDraft.value, color: tagDraft.value.color || null};
	} else if (tagSelection.value !== "inherit") {
		tag.tag_id = tagSelection.value || null;
	}
	const addresses = ruleDomain.value ? {domain: ruleDomain.value} : {destinations: selectedDestinations.value.join("\n")};
	return post("add", {...values, ...tag, ...addresses}, () => {
		rule.value = null;
		selected.value.clear();
		message.value = "Split tunnel rules saved.";
	});
}

watch(sessionId, () => {
	applied.value = {};
	gamingSession.value = null;
	sessionPaths.value = [];
	rows.value = [];
	total.value = 0;
	rule.value = null;
	selected.value.clear();
	load();
});

onMounted(() => {
	refreshStatus();
	load();
	timer = setInterval(refreshStatus, 5000);
});
onUnmounted(() => clearInterval(timer));
</script>

<template>
	<section class="container-fluid py-3">
		<h2 class="h4 mb-3"><LocaleText t="Collected Destinations" /></h2>
		<div v-if="error" class="alert alert-danger" role="alert">{{ error }}</div>
		<div v-if="message" class="alert alert-success" role="status">{{ message }}</div>

		<div v-if="sessionId" class="card card-body mb-3">
			<div class="d-flex flex-wrap gap-2 justify-content-between align-items-start">
				<div>
					<strong v-if="gamingSession">{{ gamingSession.game }}</strong>
					<div v-if="gamingSession" class="small text-body-secondary">
						{{ gamingSession.peer_name }} ({{ gamingSession.ingress }}) · {{ localTime(gamingSession.started_at / 1000) }} –
						<span v-if="gamingSession.ended_at">{{ localTime(gamingSession.ended_at / 1000) }}</span>
						<LocaleText v-else t="Capture in progress" />
					</div>
					<small class="text-body-secondary"><LocaleText t="Only destinations recorded for the selected client during this session are shown" /></small>
				</div>
				<RouterLink :to="{name: 'Gaming Guide'}" class="btn btn-sm btn-outline-secondary"><LocaleText t="Gaming Guide" /></RouterLink>
			</div>
		</div>

		<div v-if="status" class="card card-body mb-3">
			<div class="d-flex flex-wrap gap-3 align-items-center">
				<strong :class="status.running ? 'text-success' : 'text-body-secondary'">{{ status.running ? 'Running' : 'Stopped' }}</strong>
				<span v-if="status.running">{{ status.accounting ? 'Accounting on' : 'Connection counts only' }}</span>
				<span>Last flush {{ localTime(status.lastFlush) }}</span>
				<span>{{ status.rows.toLocaleString() }} rows · {{ status.sizeEstimated ? '~' : '' }}{{ size(status.sizeBytes) }}</span>
				<span v-if="status.settings.expires">Stops {{ localTime(status.settings.expires) }}</span>
				<button class="btn btn-sm btn-outline-secondary ms-auto" @click="editing = !editing">Collector settings</button>
			</div>
			<p v-if="status.error" class="text-danger mb-0 mt-2">{{ status.error }}</p>
			<div v-if="status.dns?.settings.resolver" class="mt-2">
				<p v-if="status.dns.error" class="text-warning-emphasis mb-1">{{ status.dns.error }}</p>
				<p v-if="Object.keys(status.dns.listeners).length" class="mb-1">
					Set DNS manually in the client configuration and keep this resolver enabled while clients use it.
				</p>
				<div v-for="(addresses, name) in status.dns.listeners" :key="name">
					<strong>{{ name }}</strong> · <code>{{ addresses.join(', ') }}</code>
				</div>
				<small>Domain logging {{ status.dns.settings.enabled ? 'on' : 'off' }}. DoH, DoT and other DNS resolvers bypass logging.</small>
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
					<input v-model="settings.enabled" type="checkbox" class="form-check-input me-2"> Enable collector
				</label>
				<label class="col-md-3">Collect for (hours, 0 for continuous)
					<input v-model.number="settings.hours" type="number" min="0" max="720" required class="form-control">
				</label>
				<label class="col-md-2">Retention (days)
					<input v-model.number="settings.retentionDays" type="number" min="1" max="90" required class="form-control">
				</label>
				<label class="col-md-2">Flush (seconds)
					<input v-model.number="settings.flushSeconds" type="number" min="5" max="600" required class="form-control">
				</label>
				<label class="col-md-2">Maximum rows
					<input v-model.number="settings.maxRows" type="number" min="100" max="50000" required class="form-control">
				</label>
				<label class="col-12">
					<input v-model="settings.enrich" type="checkbox" class="form-check-input me-2"> Show cached DNS and local GeoIP information
				</label>
				<fieldset class="col-12">
					<legend class="fs-6">Excluded clients</legend>
					<input v-model="clientSearch" type="search" class="form-control mb-2" placeholder="Find a client" aria-label="Find a client to exclude">
					<div class="border rounded overflow-auto p-2" style="max-height: 9rem">
						<label v-for="client in visibleClients" :key="clientKey(client)" class="d-block">
							<input v-model="settings.excluded" type="checkbox" class="form-check-input me-2" :value="clientKey(client)">
							{{ client.name }} ({{ client.ingress }})
						</label>
						<span v-if="!visibleClients.length" class="text-body-secondary">No matching clients.</span>
					</div>
				</fieldset>
			</div>
			<div class="d-flex flex-wrap gap-2 mt-3">
				<button class="btn btn-primary" :disabled="busy" type="submit">Save settings</button>
				<button class="btn btn-outline-danger ms-auto" :disabled="busy" type="button" @click="clearData">Delete all collected data</button>
			</div>
		</form>

		<form v-if="editing && dnsSettings" class="card card-body mb-3" @submit.prevent="saveDNSSettings">
			<h3 class="h6">Tunnel DNS and domain logging</h3>
			<p class="text-body-secondary">
				Logging records which domains individual VPN clients resolve and when. Enable it only when appropriate,
				and exclude clients whose DNS activity should stay private. Clients using DoH, DoT or another resolver will not be recorded.
			</p>
			<div class="row g-3">
				<label class="col-md-4">
					<input v-model="dnsSettings.resolver" class="form-check-input me-2" type="checkbox"
						@change="!dnsSettings.resolver && (dnsSettings.enabled = false)"> Enable tunnel DNS resolver
				</label>
				<label class="col-md-4">
					<input v-model="dnsSettings.enabled" class="form-check-input me-2" type="checkbox" :disabled="!dnsSettings.resolver"> Log resolved domains
				</label>
				<label class="col-md-4">Domain retention (days)
					<input v-model.number="dnsSettings.retentionDays" type="number" min="1" max="90" required class="form-control">
				</label>
				<fieldset class="col-md-6">
					<legend class="fs-6">Client interfaces serving DNS</legend>
					<label v-for="name in status?.dns?.interfaces" :key="name" class="d-block">
						<input v-model="dnsSettings.interfaces" :value="name" type="checkbox" class="form-check-input me-2">{{ name }}
					</label>
					<span v-if="!status?.dns?.interfaces.length" class="text-body-secondary">No managed interfaces.</span>
				</fieldset>
				<fieldset class="col-md-6">
					<legend class="fs-6">Clients excluded from DNS logging</legend>
					<input v-model="clientSearch" type="search" class="form-control mb-2"
						placeholder="Find a client" aria-label="Find a client to exclude from DNS logging">
					<div class="border rounded overflow-auto p-2" style="max-height: 9rem">
						<label v-for="client in dnsClients" :key="clientKey(client)" class="d-block">
							<input v-model="dnsSettings.excluded" :value="clientKey(client)" type="checkbox" class="form-check-input me-2">
							{{ client.name }} ({{ client.ingress }})
						</label>
						<span v-if="!dnsClients.length" class="text-body-secondary">No matching clients.</span>
					</div>
				</fieldset>
			</div>
			<div class="d-flex flex-wrap gap-2 mt-3">
				<button class="btn btn-primary" :disabled="busy || (dnsSettings.resolver && !dnsSettings.interfaces.length)">Save DNS settings</button>
				<button class="btn btn-outline-danger ms-auto" type="button" :disabled="busy" @click="clearDomains">Delete all domain data</button>
			</div>
		</form>

		<form class="row g-2 align-items-end mb-3" @submit.prevent="applyFilters">
			<label v-if="!sessionId" class="col-sm-6 col-lg">Client
				<select v-model="filters.client" class="form-select">
					<option value="">All clients</option>
					<option v-for="client in status?.clients" :key="clientKey(client)" :value="clientKey(client)">{{ client.name }} ({{ client.ingress }})</option>
				</select>
			</label>
			<label v-if="!sessionId" class="col-sm-3 col-lg">Last seen
				<select v-model="filters.recentHours" class="form-select">
					<option :value="0">All time</option><option :value="1">Last hour</option>
					<option :value="24">Last day</option><option :value="168">Last week</option><option :value="720">Last month</option>
				</select>
			</label>
			<label class="col-sm-3 col-lg">Protocol
				<select v-model="filters.protocol" class="form-select">
					<option value="">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option>
				</select>
			</label>
			<label class="col-sm-3 col-lg">Observed path
				<select v-model="filters.path" class="form-select">
					<option value="">All paths</option>
					<option v-if="filters.path && !observedPaths.includes(filters.path)" :value="filters.path">{{ filters.path }}</option>
					<option v-for="path in observedPaths" :key="path" :value="path">{{ path }}</option>
				</select>
			</label>
			<label class="col-sm-3 col-lg">Port from
				<input v-model.number="filters.portFrom" type="number" min="0" max="65535" class="form-control" placeholder="Any">
			</label>
			<label class="col-sm-3 col-lg">Port to
				<input v-model.number="filters.portTo" type="number" min="0" max="65535" class="form-control" placeholder="Any">
			</label>
			<label class="col-sm-3 col-lg">Minimum bytes
				<input v-model.number="filters.minTraffic" type="number" min="0" class="form-control">
			</label>
			<label class="col-sm-3 col-lg">Min. connections
				<input v-model.number="filters.minConnections" type="number" min="0" class="form-control">
			</label>
			<label class="col-sm-3 col-lg">Domain
				<input v-model.trim="filters.domain" type="search" maxlength="253" class="form-control" placeholder="example.com">
			</label>
			<label class="col-sm-3 col-lg">Group by
				<select v-model="filters.group" class="form-select">
					<option value="ip">Individual IP</option><option value="24">IPv4 /24</option><option value="16">IPv4 /16</option>
					<option value="domain">Resolved domain</option>
				</select>
			</label>
			<label class="col-sm-6 col-lg">Sort by
				<select v-model="filters.sort" class="form-select">
					<option value="traffic">Traffic</option><option value="connections">Connections</option><option value="last_seen">Last seen</option>
				</select>
			</label>
			<div class="col-12 d-flex flex-wrap align-items-center gap-3">
				<label v-if="!sessionId">From <input v-model="filters.from" type="datetime-local" class="form-control form-control-sm"></label>
				<label v-if="!sessionId">Until <input v-model="filters.until" type="datetime-local" class="form-control form-control-sm"></label>
				<label><input v-model="filters.uncovered" type="checkbox" class="form-check-input me-2"> Only destinations outside enabled rules</label>
				<button class="btn btn-outline-primary" type="submit" :disabled="busy">Apply filters</button>
			</div>
		</form>

		<div class="d-flex flex-wrap gap-2 mb-2">
			<button class="btn btn-sm btn-outline-secondary" :disabled="busy" @click="load(page)">Refresh results</button>
			<button class="btn btn-sm btn-outline-secondary" :disabled="busy || !total" @click="download('csv')">Export CSV</button>
			<button class="btn btn-sm btn-outline-secondary" :disabled="busy || !total" @click="download('txt')">Export TXT</button>
			<button v-if="!byDomain" class="btn btn-sm btn-primary ms-auto" :disabled="busy || !selectedDestinations.length" @click="chooseRule()">
				Add to Split Tunnel ({{ selectedDestinations.length }})
			</button>
		</div>

		<p v-if="byDomain" class="small text-body-secondary">
			Domains can share IPs, so traffic can appear under more than one name. CDN addresses can change.
			To add newly observed IPs later, use the same domain action and choose the existing rule and tag.
		</p>
		<form v-if="rule" class="card card-body mb-3" @submit.prevent="saveRule">
			<h3 class="h6">{{ ruleDomain ? `Add recorded IPs for ${ruleDomain}` : 'Add selected destinations' }}</h3>
			<p v-if="ruleDomain" class="small text-body-secondary">
				This uses the latest retained DNS answers from all clients for this domain. Shared CDN IPs can affect other domains.
			</p>
			<label>Use rule settings
				<select v-model="rule.existing" class="form-select" @change="tagSelection = rule.existing ? 'inherit' : ''">
					<option value="">Create rules with new settings</option>
					<option v-for="item in split.rules" :key="item.id" :value="item.id">
						{{ item.destination }} · {{ item.ingress }} → {{ item.target }} · {{ item.scope }}
					</option>
				</select>
			</label>
			<div v-if="!rule.existing" class="row g-2 mt-1">
				<label class="col-md-4">Client interface
					<select v-model="rule.ingress" required class="form-select" @change="rule.peers = []; if (rule.target === rule.ingress) rule.target = ''">
						<option value="">Choose an interface</option><option v-for="name in ingressOptions" :key="name">{{ name }}</option>
					</select>
				</label>
				<label class="col-md-4">Target interface
					<select v-model="rule.target" required class="form-select">
						<option value="">Choose an interface</option>
						<option v-for="name in targetOptions" :key="name" :value="name">{{ name }} ({{ split.interfaces[name].up ? 'up' : 'down' }})</option>
					</select>
				</label>
				<label class="col-md-4">Scope
					<select v-model="rule.scope" class="form-select" @change="rule.peers = []">
						<option value="all">All clients</option><option value="selected">Selected clients</option>
					</select>
				</label>
				<fieldset v-if="rule.scope === 'selected'" class="col-12">
					<legend class="fs-6">Clients</legend>
					<div class="border rounded overflow-auto p-2" style="max-height: 9rem">
						<label v-for="peer in rulePeers" :key="peer.id" class="d-block">
							<input v-model="rule.peers" class="form-check-input me-2" type="checkbox" :value="peer.id">{{ peer.name }}
						</label>
					</div>
				</fieldset>
				<label class="col-md-8">Note <input v-model="rule.note" class="form-control" maxlength="1024"></label>
				<label class="col-md-4 align-self-end"><input v-model="rule.enabled" type="checkbox" class="form-check-input me-2"> Enabled</label>
			</div>
			<p v-else class="small text-body-secondary mt-2 mb-0">New destination rules inherit the selected rule’s settings.</p>
			<div class="mt-2">
				<SplitTunnelTagPicker v-model="tagSelection" v-model:draft="tagDraft" :tags="split.tags ?? []" :inherit="Boolean(rule.existing)" />
			</div>
			<div class="d-flex gap-2 mt-3">
				<button class="btn btn-primary" type="submit" :disabled="busy || (!rule.existing && rule.scope === 'selected' && !rule.peers.length)">Save rules</button>
				<button class="btn btn-outline-secondary" type="button" :disabled="busy" @click="rule = null">Cancel</button>
			</div>
		</form>

		<div v-if="rows.length" class="table-responsive">
			<table class="table align-middle">
				<thead><tr>
					<th v-if="!byDomain" scope="col"><input type="checkbox" class="form-check-input" aria-label="Select this page"
						:checked="rows.every(row => selected.has(rowKey(row)))"
						@change="rows.forEach(row => selectRow(row, $event.target.checked))"></th>
					<th scope="col">{{ byDomain ? 'Domain' : 'Destination' }}</th>
					<th scope="col">{{ byDomain ? 'IPs in results' : 'Domains' }}</th>
					<th v-if="!byDomain" scope="col">Protocol / port</th><th scope="col">Connections</th>
					<th scope="col">Traffic</th><th scope="col">Clients</th><th scope="col">First seen</th>
					<th scope="col">Last seen</th><th scope="col">Observed path</th><th v-if="byDomain" scope="col">Actions</th>
				</tr></thead>
				<tbody><tr v-for="row in rows" :key="rowKey(row)">
					<td v-if="!byDomain"><input type="checkbox" class="form-check-input" :aria-label="`Select ${row.destination}`"
						:checked="selected.has(rowKey(row))" @change="selectRow(row, $event.target.checked)"></td>
					<td class="font-monospace">{{ row.destination }}
						<small v-if="row.country || row.asn" class="d-block text-body-secondary text-break">
							{{ [row.country, row.asn].filter(Boolean).join(' · ') }}
						</small>
					</td>
					<td v-if="byDomain" :title="row.addresses.slice(0, 30).join(', ')">{{ row.addresses.length }}</td>
					<td v-else class="text-break">
						<template v-if="row.domains.length">
							{{ row.domains.slice(0, 3).join(', ') }}
							<details v-if="row.domainCount > 3">
								<summary>+{{ row.domainCount - 3 }} more</summary>
								{{ row.domains.slice(3).join(', ') }}
								<small v-if="row.domainCount > row.domains.length" class="d-block">Export CSV to see all names.</small>
							</details>
						</template>
						<small v-else-if="row.ptr || row.hostname">{{ row.ptr || row.hostname }} (PTR)</small>
						<span v-else>—</span>
					</td>
					<td v-if="!byDomain">{{ row.protocol.toUpperCase() }}{{ row.port ? ` / ${row.port}` : '' }}</td>
					<td>{{ row.connections.toLocaleString() }}</td>
					<td :title="`Up ${size(row.bytes_up)} · Down ${size(row.bytes_down)}`">{{ size(row.traffic) }}</td>
					<td>{{ row.clients }}</td><td>{{ localTime(row.first_seen) }}</td><td>{{ localTime(row.last_seen) }}</td>
					<td>{{ row.paths.join(', ') }}</td>
					<td v-if="byDomain"><button type="button" class="btn btn-sm btn-outline-primary" :disabled="busy"
						@click="chooseRule(row.domain)">Add all IPs to Split Tunnel</button></td>
				</tr></tbody>
			</table>
		</div>
		<p v-else class="text-body-secondary">{{ busy ? 'Loading…' : 'No destinations match the current filters.' }}</p>
		<nav v-if="pages > 1" class="d-flex align-items-center gap-2" aria-label="Result pages">
			<button class="btn btn-sm btn-outline-secondary" :disabled="busy || page === 1" @click="load(page - 1)">Previous</button>
			<span>{{ page }} / {{ pages }}</span>
			<button class="btn btn-sm btn-outline-secondary" :disabled="busy || page >= pages" @click="load(page + 1)">Next</button>
		</nav>
	</section>
</template>
