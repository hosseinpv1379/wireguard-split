<script setup>
import {computed, onMounted, onUnmounted, ref} from "vue";
import {useRoute} from "vue-router";
import {fetchGet, fetchPost} from "@/utilities/fetch.js";
import {DashboardConfigurationStore} from "@/stores/DashboardConfigurationStore.js";
import SplitTunnelPortFields from "@/components/configurationComponents/splitTunnelPortFields.vue";
import SplitTunnelTagPicker from "@/components/configurationComponents/splitTunnelTagPicker.vue";
import LocaleText from "@/components/text/localeText.vue";

const endpoint = "/api/splitTunnelRules";
const dashboard = DashboardConfigurationStore();
const route = useRoute();
const gamePreset = ref(null);
const emptyMatch = {type: "ip", protocol: "", ports: "", confirm_ports: false};
const rules = ref([]);
const tags = ref([]);
const tagFilter = ref("all");
const tagForm = ref(null);
const tagOperation = ref(null);
const tagError = ref("");
const selectingTags = ref(false);
const selectedTagIds = ref([]);
const deleteSelectedRules = ref(false);
const tagSelection = ref("");
const tagDraft = ref({});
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
const ruleMap = computed(() => Object.fromEntries(rules.value.map(rule => [rule.id, rule])));
const tagMap = computed(() => Object.fromEntries(tags.value.map(tag => [tag.id, tag])));
const currentTag = computed(() => tagMap.value[tagFilter.value]);
const selectedTagRuleCount = computed(() => selectedTagIds.value.reduce(
	(count, id) => count + (tagMap.value[id]?.rule_count ?? 0), 0
));
const untaggedCount = computed(() => rules.value.filter(rule => !rule.tag_id).length);
const tagIngresses = computed(() => [...new Set(rules.value.filter(rule => rule.tag_id === tagFilter.value)
	.map(rule => rule.ingress))].sort());
const filteredRules = computed(() => {
	const search = filter.value.trim().toLowerCase();
	return rules.value.filter(rule =>
		(tagFilter.value === "all" || (rule.tag_id ?? "untagged") === tagFilter.value) &&
		[rule.destination, rule.protocol, rule.ports, rule.ingress, rule.target, rule.note]
			.some(value => value?.toLowerCase().includes(search))
	);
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
			tags.value = result.data.tags ?? [];
			selectedTagIds.value = selectedTagIds.value.filter(id => tagMap.value[id]);
			if (!["all", "untagged"].includes(tagFilter.value) && !tagMap.value[tagFilter.value]) {
				tagFilter.value = "all";
				tagOperation.value = null;
			}
			interfaces.value = result.data.interfaces;
			applyError.value = result.data.error ?? "";
			page.value = Math.min(page.value, pageCount.value);
		});
	} finally {
		refreshing = false;
	}
}

function startForm(action, rule) {
	gamePreset.value = null;
	tagSelection.value = rule ? rule.tag_id ?? "" : currentTag.value?.id ?? "";
	tagDraft.value = {name: "", color: "", note: ""};
	mode.value = action;
	formError.value = "";
	form.value = rule ? {
		id: rule.id, destination: rule.destination, ingress: rule.ingress, target: rule.target,
		scope: rule.scope, peers: [...rule.peers], note: rule.note, enabled: rule.enabled,
		type: rule.type ?? "ip", protocol: rule.protocol ?? "", ports: rule.ports ?? "", confirm_ports: rule.confirm_ports ?? false
	} : {
		...emptyMatch, [action === "import" ? "destinations" : "destination"]: "",
		ingress: clientInterfaces.value[0] ?? "", target: "", scope: "all", peers: [], note: "", enabled: true
	};
}

function ruleLabel(rule) {
	return [rule.destination || "Any public destination",
		rule.ports && `${rule.protocol.toUpperCase()} ${rule.ports}`].filter(Boolean).join(" · ");
}

function chooseGameProtocol(protocol) {
	const entry = gamePreset.value?.protocols.find(item => item.protocol === protocol && item.ports.length);
	if (entry) Object.assign(form.value, {type: "port", protocol, ports: entry.ports.join(","), confirm_ports: false});
}

async function prefillGame() {
	if (typeof route.query.game !== "string") return;
	await fetchGet("/api/gamingGuide", {}, result => {
		const game = result.data?.games.find(item => item.id === route.query.game && item.confidence === "verified");
		const initial = game?.protocols.find(item => item.ports.length);
		if (!initial) return;
		startForm("save");
		gamePreset.value = game;
		form.value.scope = "selected";
		form.value.note = game.name;
		chooseGameProtocol(initial.protocol);
	});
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
	if (window.confirm(`Delete the split tunnel rule for ${ruleLabel(rule)}?`)) {
		return change("delete", {id: rule.id});
	}
}

function submitRule() {
	const tag = tagSelection.value === "new"
		? {new_tag: {...tagDraft.value, color: tagDraft.value.color || null}}
		: {tag_id: tagSelection.value || null};
	const data = {...form.value, ...tag};
	if (data.type === "port") delete data.destination;
	return change(mode.value, data);
}

function selectTag(id) {
	tagFilter.value = id;
	selectingTags.value = false;
	tagOperation.value = null;
	tagForm.value = null;
	tagError.value = "";
	page.value = 1;
}

function editTag(tag) {
	selectingTags.value = false;
	tagOperation.value = null;
	tagError.value = "";
	tagForm.value = {...(tag ? {id: tag.id} : {}), name: tag?.name ?? "", color: tag?.color ?? "", note: tag?.note ?? ""};
}

function prepareTagOperation(operation) {
	selectingTags.value = false;
	tagForm.value = null;
	tagError.value = "";
	tagOperation.value = operation === "delete"
		? {delete_rules: false}
		: {operation, target: "", scope: "all", peersByIngress: Object.fromEntries(tagIngresses.value.map(name => [name, []])), tag_id: ""};
}

async function changeTag(action, data) {
	busy.value = true;
	tagError.value = "";
	try {
		await fetchPost(`/api/splitTunnelTags/${action}`, data, result => {
			if (!result.status) {
				tagError.value = result.message;
				return;
			}
			tagForm.value = null;
			tagOperation.value = null;
			if (action === "delete" && Array.isArray(data.ids)) {
				selectingTags.value = false;
				selectedTagIds.value = [];
			}
		});
		await refresh();
	} finally {
		busy.value = false;
	}
}

function startTagSelection() {
	tagForm.value = null;
	tagOperation.value = null;
	tagError.value = "";
	selectedTagIds.value = [];
	deleteSelectedRules.value = false;
	selectingTags.value = true;
}

function deleteSelectedTags() {
	const ids = [...selectedTagIds.value];
	if (!ids.length || busy.value) return;
	const delete_rules = deleteSelectedRules.value;
	const detail = delete_rules
		? `Their ${selectedTagRuleCount.value} rules will also be deleted.`
		: "Their rules will become Untagged.";
	if (window.confirm(`Delete ${ids.length} selected tags? ${detail}`)) {
		return changeTag("delete", {ids, delete_rules});
	}
}

function submitTagOperation() {
	const {operation, target, scope, peersByIngress, tag_id, delete_rules} = tagOperation.value;
	const id = currentTag.value.id;
	if (!operation) {
		if (window.confirm(delete_rules ? "Delete this tag and all its rules?" : "Delete this tag and keep its rules?")) {
			return changeTag("delete", {id, delete_rules});
		}
		return;
	}
	const values = {target: {target}, scope: {scope, peers_by_ingress: scope === "selected" ? peersByIngress : {}},
		move: {tag_id: tag_id || null}};
	return changeTag("bulk", {id, operation, ...values[operation]});
}

function deleteTagRules() {
	if (window.confirm(`Delete all rules in ${currentTag.value.name}?`)) {
		return changeTag("bulk", {id: currentTag.value.id, operation: "delete_rules"});
	}
}

function tagState(tag) {
	if (!tag.rule_count) return "Empty";
	if (!tag.enabled_count) return "Disabled";
	return tag.enabled_count === tag.rule_count ? "Enabled" : "Mixed";
}

async function exportRules(format) {
	const params = format === "txt" && tagFilter.value !== "all" ? {tag_id: tagFilter.value} : {};
	const name = currentTag.value?.name ?? "untagged";
	await fetchGet(`${endpoint}/export`, params, result => {
		if (!result.status) {
			dashboard.newMessage("Split Tunnel Rules", result.message, "warning");
			return;
		}
		const full = format === "json";
		const content = full ? JSON.stringify(result.data.rules, null, 2) : result.data.destinations;
		const url = URL.createObjectURL(new Blob([content], {type: full ? "application/json" : "text/plain"}));
		const link = document.createElement("a");
		link.href = url;
		link.download = params.tag_id ? `split-tunnel-${name}.txt` : `split-tunnel-rules.${format}`;
		link.click();
		setTimeout(() => URL.revokeObjectURL(url), 1000);
	});
}

onMounted(async () => {
	await refresh();
	await prefillGame();
	if (typeof route.query.rule === "string") {
		const rule = rules.value.find(item => item.id === route.query.rule);
		if (rule) startForm("save", rule);
	}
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
				<button class="btn btn-outline-secondary" :disabled="!(currentTag?.rule_count ?? (tagFilter === 'untagged' ? untaggedCount : rules.length))" @click="exportRules('txt')">Export IP/CIDRs</button>
				<button class="btn btn-outline-secondary" :disabled="!rules.length" @click="exportRules('json')">Export all rules</button>
			</div>
		</div>

		<div v-if="applyError" class="alert alert-warning" role="alert">{{ applyError }}</div>

		<nav class="d-flex flex-wrap gap-2 mb-3" aria-label="Filter by tag">
			<button class="btn btn-sm" :class="tagFilter === 'all' ? 'btn-primary' : 'btn-outline-secondary'" :aria-pressed="tagFilter === 'all'" @click="selectTag('all')">All ({{ rules.length }})</button>
			<button class="btn btn-sm" :class="tagFilter === 'untagged' ? 'btn-primary' : 'btn-outline-secondary'" :aria-pressed="tagFilter === 'untagged'" @click="selectTag('untagged')">Untagged ({{ untaggedCount }})</button>
			<button v-for="tag in tags" :key="tag.id" class="btn btn-sm"
				:class="tagFilter === tag.id ? 'btn-primary' : 'btn-outline-secondary'" :aria-pressed="tagFilter === tag.id" @click="selectTag(tag.id)">
				<span v-if="tag.color" class="badge rounded-pill me-1" :style="{backgroundColor: tag.color}">&nbsp;</span>{{ tag.name }} ({{ tag.rule_count }}) · {{ tagState(tag) }}
			</button>
			<button class="btn btn-sm btn-outline-primary" :disabled="busy" @click="editTag()">New tag</button>
			<button v-if="tags.length && !selectingTags" class="btn btn-sm btn-outline-secondary" :disabled="busy" @click="startTagSelection">Select tags</button>
		</nav>

		<form v-if="selectingTags" class="card card-body mb-3" @submit.prevent="deleteSelectedTags">
			<fieldset :disabled="busy">
				<legend class="h6">Select tags to delete</legend>
				<label class="d-block mb-2">
					<input type="checkbox" class="form-check-input me-2" :disabled="!tags.length"
						:checked="tags.length > 0 && selectedTagIds.length === tags.length"
						@change="selectedTagIds = $event.target.checked ? tags.map(tag => tag.id) : []">
					Select all
				</label>
				<div class="border rounded p-2 mb-3 overflow-auto" style="max-height: 12rem">
					<label v-for="tag in tags" :key="tag.id" class="d-block py-1">
						<input v-model="selectedTagIds" type="checkbox" class="form-check-input me-2" :value="tag.id">
						<span v-if="tag.color" class="badge rounded-pill me-1" :style="{backgroundColor: tag.color}">&nbsp;</span>{{ tag.name }} ({{ tag.rule_count }})
					</label>
				</div>
				<label class="d-block"><input v-model="deleteSelectedRules" type="radio" class="form-check-input me-2" :value="false">Keep rules as Untagged</label>
				<label class="d-block"><input v-model="deleteSelectedRules" type="radio" class="form-check-input me-2" :value="true">Delete the selected tags and their rules</label>
				<div class="d-flex gap-2 mt-3">
					<button class="btn btn-sm btn-danger" type="submit" :disabled="!selectedTagIds.length">
						Delete selected ({{ selectedTagIds.length }})
					</button>
					<button class="btn btn-sm btn-outline-secondary" type="button" @click="selectingTags = false">Cancel</button>
				</div>
			</fieldset>
		</form>

		<div v-if="currentTag" class="card card-body mb-3">
			<h3 class="h6 mb-1">{{ currentTag.name }} · {{ currentTag.enabled_count }} of {{ currentTag.rule_count }} enabled</h3>
			<p v-if="currentTag.note" class="mb-1 text-break">{{ currentTag.note }}</p>
			<p v-if="Object.keys(currentTag.targets).length" class="mb-2 small">
				<span v-for="(up, target) in currentTag.targets" :key="target" class="me-3">{{ target }} ({{ up === null ? 'Unknown' : up ? 'Up' : 'Down' }})</span>
			</p>
			<div class="d-flex flex-wrap gap-2">
				<button class="btn btn-sm btn-outline-secondary" :disabled="busy" @click="editTag(currentTag)">Edit tag</button>
				<button class="btn btn-sm btn-outline-secondary" :disabled="busy || currentTag.enabled_count === currentTag.rule_count" @click="changeTag('bulk', {id: currentTag.id, operation: 'enable', enabled: true})">Enable all</button>
				<button class="btn btn-sm btn-outline-secondary" :disabled="busy || !currentTag.enabled_count" @click="changeTag('bulk', {id: currentTag.id, operation: 'enable', enabled: false})">Disable all</button>
				<button class="btn btn-sm btn-outline-secondary" :disabled="busy || !currentTag.rule_count" @click="prepareTagOperation('target')">Change target</button>
				<button class="btn btn-sm btn-outline-secondary" :disabled="busy || !currentTag.rule_count" @click="prepareTagOperation('scope')">Change scope</button>
				<button class="btn btn-sm btn-outline-secondary" :disabled="busy || !currentTag.rule_count" @click="prepareTagOperation('move')">Move rules</button>
				<button class="btn btn-sm btn-outline-danger" :disabled="busy || !currentTag.rule_count" @click="deleteTagRules">Delete all rules</button>
				<button class="btn btn-sm btn-outline-danger" :disabled="busy" @click="prepareTagOperation('delete')">Delete tag</button>
			</div>
		</div>

		<div v-if="tagError" class="alert alert-danger" role="alert">{{ tagError }}</div>
		<form v-if="tagForm" class="card card-body mb-3" @submit.prevent="changeTag('save', {...tagForm, color: tagForm.color || null})">
			<h3 class="h6">{{ tagForm.id ? 'Edit tag' : 'Create tag' }}</h3>
			<div class="row g-2">
				<label class="col-md-4">Name <input v-model.trim="tagForm.name" class="form-control" required maxlength="32" pattern="[A-Za-z0-9_\-]{1,32}"></label>
				<label class="col-md-4">Color (optional) <input v-model.trim="tagForm.color" class="form-control" placeholder="#5865f2" maxlength="7" pattern="#[0-9A-Fa-f]{6}"></label>
				<label class="col-md-4">Note (optional) <input v-model="tagForm.note" class="form-control" maxlength="1024"></label>
			</div>
			<div class="d-flex gap-2 mt-3">
				<button class="btn btn-sm btn-primary" :disabled="busy">Save tag</button>
				<button class="btn btn-sm btn-outline-secondary" type="button" @click="tagForm = null">Cancel</button>
			</div>
		</form>

		<form v-if="tagOperation && currentTag" class="card card-body mb-3" @submit.prevent="submitTagOperation">
			<label v-if="tagOperation.operation === 'target'">New target interface
				<select v-model="tagOperation.target" class="form-select" required>
					<option value="">Choose an interface</option>
					<option v-for="name in Object.keys(interfaces).filter(name => !tagIngresses.includes(name))" :key="name" :value="name">{{ name }} ({{ interfaces[name].up ? 'Up' : 'Down' }})</option>
				</select>
			</label>
			<label v-else-if="tagOperation.operation === 'move'">Move rules to
				<select v-model="tagOperation.tag_id" class="form-select">
					<option value="">Untagged</option>
					<option v-for="tag in tags.filter(tag => tag.id !== currentTag.id)" :key="tag.id" :value="tag.id">{{ tag.name }}</option>
				</select>
			</label>
			<template v-else-if="tagOperation.operation === 'scope'">
				<label>New scope
					<select v-model="tagOperation.scope" class="form-select">
						<option value="all">All clients</option>
						<option value="selected">Selected clients</option>
					</select>
				</label>
				<template v-if="tagOperation.scope === 'selected'">
					<fieldset v-for="ingress in tagIngresses" :key="ingress" class="mt-2">
						<legend class="fs-6">{{ ingress }}</legend>
						<label v-for="peer in Object.values(interfaces[ingress]?.peers ?? {})" :key="peer.id" class="d-block">
							<input v-model="tagOperation.peersByIngress[ingress]" type="checkbox" class="form-check-input me-2" :value="peer.id">{{ peer.name }}
						</label>
					</fieldset>
				</template>
			</template>
			<fieldset v-else>
				<legend class="fs-6">Delete {{ currentTag.name }}</legend>
				<label class="d-block"><input v-model="tagOperation.delete_rules" type="radio" class="form-check-input me-2" :value="false">Keep rules as Untagged</label>
				<label class="d-block"><input v-model="tagOperation.delete_rules" type="radio" class="form-check-input me-2" :value="true">Delete the tag and all its rules</label>
			</fieldset>
			<div class="d-flex gap-2 mt-3">
				<button class="btn btn-sm btn-primary" :disabled="busy || (tagOperation.scope === 'selected' && !tagIngresses.every(name => tagOperation.peersByIngress[name]?.length))">Apply</button>
				<button class="btn btn-sm btn-outline-secondary" type="button" @click="tagOperation = null">Cancel</button>
			</div>
		</form>

		<form v-if="form" class="card card-body mb-3" @submit.prevent="submitRule">
			<h3 class="h5">{{ mode === 'import' ? 'Bulk import' : form.id ? 'Edit rule' : 'Add rule' }}</h3>
			<p class="small text-body-secondary">Priority: IP and ports, then IP-only, then ports-only. A winning rule with an unavailable target falls back to normal routing.</p>
			<div class="row g-3">
				<label v-if="gamePreset" class="col-12">Documented ports for {{ gamePreset.name }}
					<select :value="form.protocol" class="form-select mt-1" @change="chooseGameProtocol($event.target.value)">
						<option v-for="entry in gamePreset.protocols.filter(item => item.ports.length)" :key="entry.protocol" :value="entry.protocol">
							{{ entry.protocol.toUpperCase() }} · {{ entry.ports.join(', ') }}
						</option>
					</select>
				</label>
				<SplitTunnelPortFields v-model="form" :allow-port-only="mode !== 'import'" :mtu="interfaces[form.target]?.mtu" />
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
				<label v-else-if="form.type !== 'port'" class="col-12">
					Destination IP or CIDR
					<input v-model.trim="form.destination" class="form-control mt-1" required maxlength="43" placeholder="203.0.113.0/24">
				</label>
				<div class="col-12">
					<SplitTunnelTagPicker v-model="tagSelection" v-model:draft="tagDraft" :tags="tags" />
				</div>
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
						<th scope="col">Tag</th>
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
						<td class="font-monospace">{{ ruleLabel(rule) }}</td>
						<td><span class="badge bg-body-secondary text-body border">
							<span v-if="tagMap[rule.tag_id]?.color" class="badge rounded-pill me-1" :style="{backgroundColor: tagMap[rule.tag_id].color}">&nbsp;</span>{{ tagMap[rule.tag_id]?.name ?? 'Untagged' }}
						</span></td>
						<td>{{ rule.ingress }}</td>
						<td>{{ rule.target }} <small class="text-body-secondary">{{ rule.targetUp === undefined ? 'Unknown' : rule.targetUp ? 'Up' : 'Down' }}</small></td>
						<td>{{ rule.scope === 'all' ? 'All clients' : `Selected clients (${rule.peers.length})` }}</td>
						<td class="text-break">{{ rule.note }}</td>
						<td>
							<span class="badge" :class="rule.enabled ? 'text-bg-success' : 'text-bg-secondary'">{{ rule.enabled ? 'Enabled' : 'Disabled' }}</span>
							<div v-if="rule.warning" class="small text-warning-emphasis mt-1">{{ rule.warning }}</div>
							<details v-if="rule.conflicts?.length" class="small text-warning-emphasis mt-1">
								<summary>Overlapping routes to different targets</summary>
								<ul class="mb-0">
									<li v-for="id in rule.conflicts" :key="id">{{ ruleLabel(ruleMap[id]) }} → {{ ruleMap[id].target }}</li>
								</ul>
							</details>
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
