<script setup>
import {computed, onMounted, onUnmounted, ref} from "vue";
import {fetchGet, fetchPost} from "@/utilities/fetch.js";
import SplitTunnelTagPicker from "@/components/configurationComponents/splitTunnelTagPicker.vue";
import LocaleText from "@/components/text/localeText.vue";

const endpoint = "/api/collectedDestinations";
const settingsFields = ["enabled", "hours", "flushSeconds", "retentionDays", "maxRows", "enrich"];
const status = ref(null);
const settings = ref(null);
const editing = ref(false);
const filters = ref({client: "", recentHours: 0, protocol: "", path: "", portFrom: "", portTo: "", minTraffic: 0,
	minConnections: 0, uncovered: false, group: "ip", sort: "traffic", from: "", until: ""});
const applied = ref({});
const rows = ref([]);
const total = ref(0);
const page = ref(1);
const selected = ref(new Map());
const message = ref("");
const error = ref("");
const busy = ref(false);
const rule = ref(null);
const split = ref({rules: [], interfaces: {}, tags: []});
const tagSelection = ref("");
const tagDraft = ref({});
const clientSearch = ref("");
let timer;
let polling = false;

const clientKey = client => JSON.stringify([client.ingress, client.peer]);
const rowKey = row => JSON.stringify([row.destination, row.protocol, row.port]);
const selectedDestinations = computed(() => [...new Set(selected.value.values())]);
const visibleClients = computed(() => (status.value?.clients ?? []).filter(client =>
	`${client.name} ${client.ingress}`.toLowerCase().includes(clientSearch.value.trim().toLowerCase())));
const ingressOptions = computed(() => Object.keys(split.value.interfaces).filter(name => split.value.interfaces[name].managed));
const targetOptions = computed(() => Object.keys(split.value.interfaces).filter(name => name !== rule.value?.ingress));
const rulePeers = computed(() => Object.values(split.value.interfaces[rule.value?.ingress]?.peers ?? {}));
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
	await post("list", {filters: applied.value, page: newPage}, data => {
		rows.value = data.rows;
		total.value = data.total;
		page.value = newPage;
	});
}

function applyFilters() {
	const portFrom = filters.value.portFrom === "" ? null : Number(filters.value.portFrom);
	const portTo = filters.value.portTo === "" ? null : Number(filters.value.portTo);
	if (portFrom !== null && portTo !== null && portFrom > portTo) {
		error.value = "The first port must be less than or equal to the last port.";
		return;
	}
	applied.value = {...filters.value,
		client: filters.value.client ? JSON.parse(filters.value.client) : null,
		recentHours: Number(filters.value.recentHours),
		minTraffic: Number(filters.value.minTraffic),
		minConnections: Number(filters.value.minConnections),
		portFrom,
		portTo,
		from: filters.value.from ? Math.floor(new Date(filters.value.from).getTime() / 1000) : 0,
		until: filters.value.until ? Math.floor(new Date(filters.value.until).getTime() / 1000) : 0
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

async function clearData() {
	if (!window.confirm("Permanently delete all collected destination data?")) return;
	await post("clear", {confirm: true}, () => {
		selected.value.clear();
		rows.value = [];
		total.value = 0;
		page.value = 1;
		message.value = "Collected data deleted.";
	});
	await refreshStatus();
}

function download(format) {
	return post("export", {filters: applied.value, format}, data => {
		const url = URL.createObjectURL(new Blob([data], {type: format === "csv" ? "text/csv" : "text/plain"}));
		const link = document.createElement("a");
		link.href = url;
		link.download = `collected-destinations.${format}`;
		link.click();
		setTimeout(() => URL.revokeObjectURL(url), 1000);
	});
}

async function chooseRule() {
	await fetchGet("/api/splitTunnelRules", {}, result => {
		if (!result.status) {
			error.value = result.message;
			return;
		}
		split.value = result.data;
		tagSelection.value = "";
		tagDraft.value = {name: "", color: "", note: ""};
		rule.value = {existing: "", ingress: applied.value.client?.[0] ?? ingressOptions.value[0] ?? "",
			target: "", scope: "all", peers: [], enabled: true, note: ""};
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
	return post("add", {...values, ...tag, destinations: selectedDestinations.value.join("\n")}, () => {
		rule.value = null;
		selected.value.clear();
		message.value = "Split tunnel rules saved.";
	});
}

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

		<form class="row g-2 align-items-end mb-3" @submit.prevent="applyFilters">
			<label class="col-sm-6 col-lg">Client
				<select v-model="filters.client" class="form-select">
					<option value="">All clients</option>
					<option v-for="client in status?.clients" :key="clientKey(client)" :value="clientKey(client)">{{ client.name }} ({{ client.ingress }})</option>
				</select>
			</label>
			<label class="col-sm-3 col-lg">Last seen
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
					<option v-if="filters.path && !status?.observedPaths?.includes(filters.path)" :value="filters.path">{{ filters.path }}</option>
					<option v-for="path in status?.observedPaths" :key="path" :value="path">{{ path }}</option>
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
			<label class="col-sm-3 col-lg">Group IPv4 by
				<select v-model="filters.group" class="form-select">
					<option value="ip">Individual IP</option><option value="24">/24</option><option value="16">/16</option>
				</select>
			</label>
			<label class="col-sm-6 col-lg">Sort by
				<select v-model="filters.sort" class="form-select">
					<option value="traffic">Traffic</option><option value="connections">Connections</option><option value="last_seen">Last seen</option>
				</select>
			</label>
			<div class="col-12 d-flex flex-wrap align-items-center gap-3">
				<label>From <input v-model="filters.from" type="datetime-local" class="form-control form-control-sm"></label>
				<label>Until <input v-model="filters.until" type="datetime-local" class="form-control form-control-sm"></label>
				<label><input v-model="filters.uncovered" type="checkbox" class="form-check-input me-2"> Only destinations outside enabled rules</label>
				<button class="btn btn-outline-primary" type="submit" :disabled="busy">Apply filters</button>
			</div>
		</form>

		<div class="d-flex flex-wrap gap-2 mb-2">
			<button class="btn btn-sm btn-outline-secondary" :disabled="busy" @click="load(page)">Refresh results</button>
			<button class="btn btn-sm btn-outline-secondary" :disabled="busy || !total" @click="download('csv')">Export CSV</button>
			<button class="btn btn-sm btn-outline-secondary" :disabled="busy || !total" @click="download('txt')">Export TXT</button>
			<button class="btn btn-sm btn-primary ms-auto" :disabled="busy || !selectedDestinations.length" @click="chooseRule">
				Add to Split Tunnel ({{ selectedDestinations.length }})
			</button>
		</div>

		<form v-if="rule" class="card card-body mb-3" @submit.prevent="saveRule">
			<h3 class="h6">Add selected destinations</h3>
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
					<th scope="col"><input type="checkbox" class="form-check-input" aria-label="Select this page"
						:checked="rows.every(row => selected.has(rowKey(row)))"
						@change="rows.forEach(row => selectRow(row, $event.target.checked))"></th>
					<th scope="col">Destination</th><th scope="col">Protocol / port</th><th scope="col">Connections</th>
					<th scope="col">Traffic</th><th scope="col">Clients</th><th scope="col">First seen</th>
					<th scope="col">Last seen</th><th scope="col">Observed path</th>
				</tr></thead>
				<tbody><tr v-for="row in rows" :key="rowKey(row)">
					<td><input type="checkbox" class="form-check-input" :aria-label="`Select ${row.destination}`"
						:checked="selected.has(rowKey(row))" @change="selectRow(row, $event.target.checked)"></td>
					<td class="font-monospace">{{ row.destination }}
						<small v-if="row.hostname || row.country || row.asn" class="d-block text-body-secondary text-break">
							{{ [row.hostname, row.country, row.asn].filter(Boolean).join(' · ') }}
						</small>
					</td>
					<td>{{ row.protocol.toUpperCase() }}{{ row.port ? ` / ${row.port}` : '' }}</td>
					<td>{{ row.connections.toLocaleString() }}</td>
					<td :title="`Up ${size(row.bytes_up)} · Down ${size(row.bytes_down)}`">{{ size(row.traffic) }}</td>
					<td>{{ row.clients }}</td><td>{{ localTime(row.first_seen) }}</td><td>{{ localTime(row.last_seen) }}</td>
					<td>{{ row.paths.join(', ') }}</td>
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
