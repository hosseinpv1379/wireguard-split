<script setup>
import {computed, onMounted, onUnmounted, ref} from "vue";
import {fetchGet, fetchPost} from "@/utilities/fetch.js";
import {DashboardConfigurationStore} from "@/stores/DashboardConfigurationStore.js";
import LocaleText from "@/components/text/localeText.vue";

const endpoint = "/api/splitTunnelRules";
const dashboard = DashboardConfigurationStore();
const rules = ref([]);
const interfaces = ref({});
const applyError = ref("");
const formError = ref("");
const form = ref(null);
const mode = ref("save");
const busy = ref(false);
const filter = ref("");
const page = ref(1);
const pageSize = 50;
let timer;
let refreshing = false;

const clientInterfaces = computed(() => Object.keys(interfaces.value).filter(name => interfaces.value[name].managed));
const clients = computed(() => {
	const known = interfaces.value[form.value?.ingress]?.peers ?? {};
	const available = Object.values(known).sort((left, right) => left.name.localeCompare(right.name));
	const missing = (form.value?.peers ?? []).filter(id => !known[id])
		.map(id => ({id, name: `Missing peer (${id})`, addresses: []}));
	return [...available, ...missing];
});
const targets = computed(() => Object.keys(interfaces.value).filter(name => name !== form.value?.ingress));
const filteredRules = computed(() => {
	const search = filter.value.trim().toLowerCase();
	return rules.value.filter(rule => [rule.destination, rule.ingress, rule.target, rule.note]
		.some(value => value.toLowerCase().includes(search)));
});
const pageCount = computed(() => Math.max(1, Math.ceil(filteredRules.value.length / pageSize)));
const visibleRules = computed(() => filteredRules.value.slice((page.value - 1) * pageSize, page.value * pageSize));

async function refresh() {
	if (refreshing) return;
	refreshing = true;
	try {
		await fetchGet(endpoint, {}, result => {
			if (!result.status) {
				applyError.value = result.message;
				return;
			}
			rules.value = result.data.rules;
			interfaces.value = result.data.interfaces;
			applyError.value = result.data.error ?? "";
			page.value = Math.min(page.value, pageCount.value);
		});
	} finally {
		refreshing = false;
	}
}

function startForm(action, rule) {
	mode.value = action;
	formError.value = "";
	form.value = rule ? {
		id: rule.id, destination: rule.destination, ingress: rule.ingress, target: rule.target,
		scope: rule.scope, peers: [...rule.peers], note: rule.note, enabled: rule.enabled
	} : {
		[action === "import" ? "destinations" : "destination"]: "",
		ingress: clientInterfaces.value[0] ?? "", target: "", scope: "all", peers: [], note: "", enabled: true
	};
}

function changeIngress() {
	form.value.peers = [];
	if (form.value.ingress === form.value.target) form.value.target = "";
}

async function change(action, data) {
	busy.value = true;
	formError.value = "";
	try {
		await fetchPost(`${endpoint}/${action}`, data, result => {
			if (!result.status) {
				if (action === "save" || action === "import") formError.value = result.message;
				else dashboard.newMessage("Split Tunnel Rules", result.message, "warning");
				return;
			}
			if (action === "save" || action === "import") form.value = null;
		});
		await refresh();
	} finally {
		busy.value = false;
	}
}

function removeRule(rule) {
	if (window.confirm(`Delete the split tunnel rule for ${rule.destination}?`)) {
		return change("delete", {id: rule.id});
	}
}

async function exportRules(format) {
	await fetchGet(`${endpoint}/export`, {}, result => {
		if (!result.status) {
			dashboard.newMessage("Split Tunnel Rules", result.message, "warning");
			return;
		}
		const full = format === "json";
		const content = full ? JSON.stringify(result.data.rules, null, 2) : result.data.destinations;
		const url = URL.createObjectURL(new Blob([content], {type: full ? "application/json" : "text/plain"}));
		const link = document.createElement("a");
		link.href = url;
		link.download = `split-tunnel-rules.${format}`;
		link.click();
		setTimeout(() => URL.revokeObjectURL(url), 1000);
	});
}

onMounted(() => {
	refresh();
	timer = setInterval(() => { if (!busy.value) refresh(); }, 5000);
});
onUnmounted(() => clearInterval(timer));
</script>

<template>
	<section class="container-fluid py-3">
		<div class="d-flex flex-wrap gap-2 justify-content-between align-items-center mb-3">
			<h2 class="h4 mb-0"><LocaleText t="Split Tunnel Rules" /></h2>
			<div class="d-flex flex-wrap gap-2">
				<button class="btn btn-primary" :disabled="busy || !clientInterfaces.length" @click="startForm('save')">Add rule</button>
				<button class="btn btn-outline-secondary" :disabled="busy || !clientInterfaces.length" @click="startForm('import')">Bulk import</button>
				<button class="btn btn-outline-secondary" :disabled="!rules.length" @click="exportRules('txt')">Export IP/CIDRs</button>
				<button class="btn btn-outline-secondary" :disabled="!rules.length" @click="exportRules('json')">Export rules</button>
			</div>
		</div>

		<div v-if="applyError" class="alert alert-warning" role="alert">{{ applyError }}</div>

		<form v-if="form" class="card card-body mb-3" @submit.prevent="change(mode, form)">
			<h3 class="h5">{{ mode === 'import' ? 'Bulk import' : form.id ? 'Edit rule' : 'Add rule' }}</h3>
			<div class="row g-3">
				<label class="col-md-4">
					Client interface
					<select v-model="form.ingress" class="form-select mt-1" required @change="changeIngress">
						<option v-if="form.ingress && !clientInterfaces.includes(form.ingress)" :value="form.ingress" disabled>{{ form.ingress }} (missing)</option>
						<option disabled value="">Choose an interface</option>
						<option v-for="name in clientInterfaces" :key="name" :value="name">{{ name }}</option>
					</select>
				</label>
				<label class="col-md-4">
					Target interface
					<select v-model="form.target" class="form-select mt-1" required>
						<option v-if="form.target && !targets.includes(form.target)" :value="form.target" disabled>{{ form.target }} (missing)</option>
						<option disabled value="">Choose an interface</option>
						<option v-for="name in targets" :key="name" :value="name">{{ name }} ({{ interfaces[name].up ? 'up' : 'down' }})</option>
					</select>
				</label>
				<label class="col-md-4">
					Scope
					<select v-model="form.scope" class="form-select mt-1" @change="form.peers = []">
						<option value="all">All clients</option>
						<option value="selected">Selected clients</option>
					</select>
				</label>
				<fieldset v-if="form.scope === 'selected'" class="col-12">
					<legend class="fs-6 mb-1">Clients</legend>
					<div v-if="clients.length" class="border rounded p-2 overflow-auto" style="max-height: 12rem">
						<label v-for="client in clients" :key="client.id" class="d-flex align-items-center gap-2 py-1">
							<input v-model="form.peers" class="form-check-input m-0" type="checkbox" :value="client.id">
							<span class="text-break">{{ client.name }}</span>
							<small v-if="client.addresses.length" class="text-body-secondary">{{ client.addresses.join(', ') }}</small>
						</label>
					</div>
					<p v-else class="small text-body-secondary mb-0">No peers are available on this interface.</p>
				</fieldset>
				<label v-if="mode === 'import'" class="col-12">
					Destinations (one IP or CIDR per line)
					<textarea v-model="form.destinations" class="form-control mt-1" rows="6" required maxlength="480000" />
				</label>
				<label v-else class="col-12">
					Destination IP or CIDR
					<input v-model.trim="form.destination" class="form-control mt-1" required maxlength="43" placeholder="203.0.113.0/24">
				</label>
				<label class="col-12">
					Note
					<input v-model="form.note" class="form-control mt-1" maxlength="1024">
				</label>
				<label class="col-12">
					<input v-model="form.enabled" class="form-check-input me-2" type="checkbox">
					Enabled
				</label>
			</div>
			<div v-if="formError" class="alert alert-danger mt-3 mb-0" role="alert">{{ formError }}</div>
			<div class="d-flex gap-2 mt-3">
				<button class="btn btn-primary" :disabled="busy || (form.scope === 'selected' && !form.peers.length)" type="submit">
					{{ mode === 'import' ? 'Import' : 'Save rule' }}
				</button>
				<button class="btn btn-outline-secondary" type="button" :disabled="busy" @click="form = null">Cancel</button>
			</div>
		</form>

		<label v-if="rules.length" class="d-block mb-3">
			Search rules
			<input v-model="filter" class="form-control mt-1" type="search" @input="page = 1">
		</label>
		<div v-if="visibleRules.length" class="table-responsive">
			<table class="table align-middle">
				<thead>
					<tr>
						<th scope="col">Destination</th>
						<th scope="col">Client interface</th>
						<th scope="col">Target interface</th>
						<th scope="col">Scope</th>
						<th scope="col">Note</th>
						<th scope="col">Status</th>
						<th scope="col">Actions</th>
					</tr>
				</thead>
				<tbody>
					<tr v-for="rule in visibleRules" :key="rule.id">
						<td class="font-monospace">{{ rule.destination }}</td>
						<td>{{ rule.ingress }}</td>
						<td>{{ rule.target }} <small class="text-body-secondary">{{ rule.targetUp === undefined ? 'Unknown' : rule.targetUp ? 'Up' : 'Down' }}</small></td>
						<td>{{ rule.scope === 'all' ? 'All clients' : `Selected clients (${rule.peers.length})` }}</td>
						<td class="text-break">{{ rule.note }}</td>
						<td>
							<span class="badge" :class="rule.enabled ? 'text-bg-success' : 'text-bg-secondary'">{{ rule.enabled ? 'Enabled' : 'Disabled' }}</span>
							<div v-if="rule.warning" class="small text-warning-emphasis mt-1">{{ rule.warning }}</div>
						</td>
						<td>
							<div class="d-flex flex-wrap gap-1">
								<button class="btn btn-sm btn-outline-secondary" :disabled="busy" @click="startForm('save', rule)">Edit</button>
								<button class="btn btn-sm btn-outline-secondary" :disabled="busy" @click="change('toggle', {id: rule.id, enabled: !rule.enabled})">
									{{ rule.enabled ? 'Disable' : 'Enable' }}
								</button>
								<button class="btn btn-sm btn-outline-danger" :disabled="busy" @click="removeRule(rule)">Delete</button>
							</div>
						</td>
					</tr>
				</tbody>
			</table>
		</div>
		<p v-else class="text-body-secondary">{{ rules.length ? 'No matching rules.' : 'No split tunnel rules yet.' }}</p>
		<nav v-if="pageCount > 1" class="d-flex align-items-center gap-2" aria-label="Rule pages">
			<button class="btn btn-sm btn-outline-secondary" :disabled="page === 1" @click="page--">Previous</button>
			<span>{{ page }} / {{ pageCount }}</span>
			<button class="btn btn-sm btn-outline-secondary" :disabled="page === pageCount" @click="page++">Next</button>
		</nav>
	</section>
</template>
