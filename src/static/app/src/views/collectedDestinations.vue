<script setup>
import {computed, nextTick, onMounted, onUnmounted, ref, watch} from "vue";
import {useRoute, useRouter} from "vue-router";
import {fetchGet, fetchPost} from "@/utilities/fetch.js";
import GameAnalytics from "@/components/destinationExplorer/gameAnalytics.vue";
import CollectorSettings from "@/components/destinationExplorer/collectorSettings.vue";
import ExplorerTable from "@/components/destinationExplorer/explorerTable.vue";
import RuleDialog from "@/components/destinationExplorer/ruleDialog.vue";
import {clientKey, columns, refKey, useExplorerText, views} from "@/components/destinationExplorer/text.js";

const {t, rtl, size, localTime} = useExplorerText();
const endpoint = "/api/collectedDestinations";
const route = useRoute();
const router = useRouter();
const sessionId = computed(() => typeof route.query.session === "string" ? route.query.session : "");
const status = ref(null);
const split = ref({interfaces: {}, rules: [], tags: []});
const guide = ref({sessions: [], clients: []});
const prefs = ref({presets: [], ignored: []});
const initial = {client: null, protocol: "", tag: "", rule: "", path: "", coverage: "", domain: "", ip: "", search: "",
	port: null, portFrom: null, portTo: null, minutes: 0, from: 0, until: 0, minTraffic: 0, minConnections: 0, minClients: 0,
	sort: "traffic", subnet: "24", showIgnored: false, baseline: 0, compare: ""};
const draft = ref({...initial});
const applied = ref({...initial});
const view = ref("flat");
const rows = ref([]);
const total = ref(0);
const duration = ref(null);
const page = ref(1);
const pageSize = ref(50);
const gamingSession = ref(null);
const sessionPaths = ref([]);
const selection = ref(new Map());
const expanded = ref(new Map());
const suggestions = ref(null);
const drawer = ref(null);
const rule = ref(null);
const ruleArea = ref(null);
const preview = ref(null);
const ruleError = ref("");
const searchInput = ref(null);
const drawerClose = ref(null);
const autoRefresh = ref(10);
const busy = ref(false);
const loading = ref(false);
const settingBusy = ref(false);
const notice = ref("");
const error = ref("");
const preset = ref("");
const showCapture = ref(false);
const capture = ref({game: "", client: ""});
const chartMax = computed(() => Math.max(1, ...(drawer.value?.data?.series ?? []).map(point => point.traffic)));
let revision = 0;
let tick;
let statusTick;
let searchTick;

let storedColumns = {};
try { storedColumns = JSON.parse(localStorage.getItem("wgd-collector-columns") ?? "{}") ?? {}; } catch {}
const order = ref([...new Set([...(Array.isArray(storedColumns.order) ? storedColumns.order.filter(key => key in columns) : []),
	...Object.keys(columns)])]);
const hidden = ref(Array.isArray(storedColumns.hidden) ? storedColumns.hidden.filter(key => key in columns && key !== "label") : []);
const widths = ref(storedColumns.widths && typeof storedColumns.widths === "object" ? storedColumns.widths : {});
const shown = computed(() => order.value.filter(key => !hidden.value.includes(key)
	&& (view.value === "flat" || !["domains", "paths", "rules"].includes(key))));
const flatColumns = computed(() => order.value.filter(key => !hidden.value.includes(key)));
watch([order, hidden, widths], () => localStorage.setItem("wgd-collector-columns",
	JSON.stringify({order: order.value, hidden: hidden.value, widths: widths.value})), {deep: true});

const clients = computed(() => status.value?.clients ?? []);
const paths = computed(() => [...new Set(["main", ...(sessionId.value ? sessionPaths.value : status.value?.observedPaths ?? []),
	...Object.keys(split.value.interfaces ?? {})])]);
const activeCapture = computed(() => guide.value.sessions.find(item => item.ended_at === null));
const pages = computed(() => Math.max(1, Math.ceil(total.value / pageSize.value)));
const clientFilter = computed({
	get: () => draft.value.client ? JSON.stringify(draft.value.client) : "",
	set: value => draft.value.client = value ? JSON.parse(value) : null,
});
const timeFilter = computed({
	get: () => (draft.value.from || draft.value.until) ? "custom" : String(draft.value.minutes),
	set: value => {
		draft.value.minutes = value === "custom" ? 0 : Number(value);
		if (value === "custom") {
			draft.value.from = Math.floor(Date.now() / 1000) - 3600;
			draft.value.until = Math.floor(Date.now() / 1000);
		} else {
			draft.value.from = 0;
			draft.value.until = 0;
		}
	},
});

function context() {
	return {filters: applied.value, view: view.value, ...(sessionId.value ? {session: sessionId.value} : {})};
}

async function request(action, data = {}) {
	let result = null;
	await fetchPost(`${endpoint}/explore/${action}`, data, response => result = response);
	return result;
}

async function refreshStatus() {
	if (settingBusy.value) return;
	settingBusy.value = true;
	try {
		await fetchGet(`${endpoint}/status`, {}, result => {
			if (result.status) status.value = result.data;
		});
		await fetchGet("/api/gamingGuide", {}, result => {
			if (result.status) guide.value = result.data;
		});
	} finally {
		settingBusy.value = false;
	}
}

async function refreshRules() {
	await fetchGet("/api/splitTunnelRules", {}, result => {
		if (result.status) split.value = result.data;
		else error.value = result.message;
	});
}

async function refreshPrefs() {
	const response = await request("prefs");
	if (response?.status) prefs.value = response.data;
}

async function load(newPage = page.value, soft = false) {
	if (loading.value && soft) return;
	const requestVersion = ++revision;
	loading.value = true;
	try {
		const response = await request("list", {...context(), page: newPage});
		if (requestVersion !== revision || !response) return;
		if (!response.status) {
			error.value = response.message;
			return;
		}
		const result = response.data;
		rows.value = result.rows;
		total.value = result.total;
		duration.value = result.queryMs;
		page.value = newPage;
		pageSize.value = result.pageSize;
		gamingSession.value = result.session ?? null;
		sessionPaths.value = result.sessionPaths ?? [];
		if (page.value > pages.value) return load(pages.value);
		if (soft) {
			for (const row of rows.value) {
				const group = {view: view.value, key: row.key};
				const state = expanded.value.get(refKey(group));
				if (state && !state.loading) void loadMembers(group, state.page);
			}
		}
	} finally {
		if (requestVersion === revision) loading.value = false;
	}
}

function dateValue(value) {
	if (!value) return "";
	const date = new Date(value * 1000);
	if (!Number.isFinite(date.getTime())) return "";
	return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
function setDate(field, value) {
	draft.value[field] = value ? Math.floor(new Date(value).getTime() / 1000) : 0;
}

function readUrl() {
	let saved = {};
	try {
		const parsed = JSON.parse(typeof route.query.filters === "string" ? route.query.filters : "{}");
		if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
			saved = Object.fromEntries(Object.entries(parsed).filter(([key]) => Object.hasOwn(initial, key)));
		}
	} catch {}
	return {filters: {...initial, ...saved}, view: Object.hasOwn(views, route.query.view) ? route.query.view : "flat"};
}

function updateQuery(filters, tab = view.value) {
	const compact = Object.fromEntries(Object.entries(filters).filter(([key, value]) => value !== initial[key]));
	return router.replace({query: {...(sessionId.value ? {session: sessionId.value} : {}),
		...(tab !== "flat" ? {view: tab} : {}), ...(Object.keys(compact).length ? {filters: JSON.stringify(compact)} : {})}});
}

function changed() {
	const next = readUrl();
	view.value = next.view;
	draft.value = {...next.filters};
	applied.value = next.filters;
	rows.value = [];
	total.value = 0;
	error.value = "";
	selection.value.clear();
	expanded.value.clear();
	suggestions.value = null;
	rule.value = null;
	drawer.value = null;
	void load(1);
}

function applyFilters() {
	const values = {...draft.value};
	for (const field of ["port", "portFrom", "portTo", "minTraffic", "minConnections", "minClients", "baseline"]) {
		const value = values[field];
		values[field] = value === "" || value === null ? (field.startsWith("port") ? null : 0) : Number(value);
	}
	return updateQuery(values);
}

function quickSearch() {
	clearTimeout(searchTick);
	searchTick = setTimeout(() => updateQuery({...applied.value, search: draft.value.search}), 350);
}

function changeSelection(refs, checked) {
	for (const ref of (Array.isArray(refs) ? refs : [refs])) {
		if (checked) selection.value.set(refKey(ref), ref);
		else selection.value.delete(refKey(ref));
	}
}

async function loadMembers(group, newPage = 1) {
	const key = refKey(group);
	const prior = expanded.value.get(key) ?? {rows: [], total: 0, page: 1};
	const token = Symbol();
	const state = {...prior, loading: true, token};
	expanded.value.set(key, state);
	const response = await request("list", {...context(), page: newPage, view: "flat", within: group});
	if (expanded.value.get(key)?.token !== token) return;
	expanded.value.set(key, response?.status ? {...response.data, page: newPage, loading: false}
		: {...prior, loading: false, error: response?.message});
}

function toggleMembers(group) {
	const key = refKey(group);
	if (expanded.value.has(key)) expanded.value.delete(key);
	else void loadMembers(group);
}

function drill(client) {
	return updateQuery({...applied.value, client}, "flat");
}

async function detail(ref) {
	const ip = ref.key[0];
	drawer.value = {ref, loading: true};
	const response = await request("detail", {...context(), ip});
	if (ref !== drawer.value?.ref && refKey(ref) !== (drawer.value ? refKey(drawer.value.ref) : "")) return;
	drawer.value = {ref, data: response?.data, error: response?.status ? "" : response?.message};
	drawerClose.value?.focus();
}

async function mutation(action, data, message) {
	if (busy.value) return null;
	busy.value = true;
	error.value = "";
	try {
		const response = await request(action, data);
		if (response?.status) {
			notice.value = message ? t(message) : "";
			return response.data ?? true;
		}
		error.value = response?.message ?? t("Request failed");
		return null;
	} finally {
		busy.value = false;
	}
}

async function managePreset(action, name) {
	const data = action === "savePreset" ? {name: name.trim(), value: {filters: applied.value, view: view.value}} : {name};
	const result = await mutation(action, data, action === "savePreset" ? "Preset saved" : "Preset deleted");
	if (result) {
		prefs.value = result;
		preset.value = "";
	}
}

async function ignore(refs) {
	const result = await mutation("ignore", {...context(), selection: refs ?? [...selection.value.values()]}, "Destinations hidden");
	if (result !== null) {
		drawer.value = null;
		selection.value.clear();
		await Promise.all([load(), refreshPrefs()]);
	}
}

async function unignore(name) {
	const result = await mutation("unignore", {name}, "Destination restored");
	if (result) {
		prefs.value = result;
		await load();
	}
}

async function suggest() {
	const result = await mutation("suggest", context());
	if (result) suggestions.value = result;
}

async function openRule(mode, refs = [...selection.value.values()], match, analyticsFilters) {
	if (!refs.length) return;
	await refreshRules();
	preview.value = null;
	ruleError.value = "";
	rule.value = {mode, refs, match, analyticsFilters};
	await nextTick();
	ruleArea.value?.scrollIntoView({block: "start"});
}

async function ruleAction(action, options) {
	if (!rule.value || busy.value) return;
	busy.value = true;
	ruleError.value = "";
	try {
		let response;
        if (rule.value.analyticsFilters) {
            await fetchPost(endpoint + "/analytics/" + action + "Rule", {filters: rule.value.analyticsFilters,
                options, selection: rule.value.refs.map(ref => ref.key), token: preview.value?.token}, r => response = r);
        } else response = await request(action, {...context(), options, selection: rule.value.refs,
			...(action === "apply" ? {token: preview.value?.token} : {})});
		if (!response?.status) {
			ruleError.value = response?.message ?? t("Request failed");
			if (action === "apply") preview.value = null;
			return;
		}
		if (action === "preview") preview.value = response.data;
		else {
			rule.value = null;
			selection.value.clear();
			notice.value = t("Split tunnel rules saved");
			await Promise.all([load(), refreshRules()]);
		}
	} finally {
		busy.value = false;
	}
}

async function download(format) {
	const data = await mutation("export", {...context(), format});
	if (data === null) return;
	const url = URL.createObjectURL(new Blob([data === true ? "" : data], {type: format === "csv" ? "text/csv" : "text/plain"}));
	const anchor = document.createElement("a");
	anchor.href = url;
	anchor.download = `collected-${view.value}.${format}`;
	anchor.click();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function sessionAction(action, values) {
	if (busy.value) return;
	busy.value = true;
	try {
		await fetchPost(`/api/gamingGuide/session/${action}`, values, result => {
			if (!result.status) {
				error.value = result.message;
				return;
			}
			if (action === "start") {
				showCapture.value = false;
				router.replace({query: {session: result.data.id}});
			}
		});
		await refreshStatus();
		if (action === "stop") await load();
		if (action === "delete" && values.id === sessionId.value) router.replace({query: {}});
	} finally {
		busy.value = false;
	}
}

function windowConfirmDelete(id) {
	if (window.confirm(t("Delete this gaming session and its captured destinations?"))) {
		return sessionAction("delete", {id, confirm: true});
	}
}

function moveColumn(key, offset) {
	const index = order.value.indexOf(key);
	if (index + offset < 0 || index + offset >= order.value.length) return;
	const next = [...order.value];
	next.splice(index, 1);
	next.splice(index + offset, 0, key);
	order.value = next;
}

function keyboard(event) {
	if (event.key === "Escape") {
		if (drawer.value) drawer.value = null;
		else selection.value.clear();
		return;
	}
	if (event.target.closest?.("input,textarea,select,[contenteditable=true]")) return;
	if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a") {
		event.preventDefault();
		changeSelection(rows.value.map(row => ({view: view.value, key: row.key})), true);
	} else if (event.key === "/") {
		event.preventDefault();
		searchInput.value?.focus();
	}
}

async function copy(value) {
	try {
		await navigator.clipboard.writeText(value);
		notice.value = t("Copied");
	} catch {
		const input = document.createElement("textarea");
		input.value = value;
		document.body.append(input);
		input.select();
		notice.value = document.execCommand("copy") ? t("Copied") : "";
		input.remove();
	}
}

watch(() => route.fullPath, changed);
watch(autoRefresh, seconds => {
	clearInterval(tick);
	if (seconds) tick = setInterval(() => {
		if (status.value?.running && !loading.value) void load(page.value, true);
	}, seconds * 1000);
}, {immediate: true});
onMounted(() => {
	changed();
	void Promise.all([refreshStatus(), refreshPrefs(), refreshRules()]);
	statusTick = setInterval(refreshStatus, 5000);
	window.addEventListener("keydown", keyboard);
});
onUnmounted(() => {
	clearInterval(tick);
	clearInterval(statusTick);
	clearTimeout(searchTick);
	window.removeEventListener("keydown", keyboard);
});
</script>

<template>
	<section class="container-fluid py-3" :dir="rtl ? 'rtl' : 'ltr'">
		<h2 class="h4 mb-3">{{ t("Collected Destinations") }}</h2>
		<div v-if="error" class="alert alert-danger" role="alert">{{ error }}</div>
		<div v-if="notice" class="alert alert-success" role="status">{{ notice }}</div>
		<GameAnalytics :clients="guide.clients" :split="split" :session-id="sessionId" @rule="openRule"
            @clear="selection.clear(); refreshPrefs(); sessionId ? router.replace({query: {}}) : load(1); refreshStatus()" />
		<CollectorSettings :status="status" @status="refreshStatus" @dns-cleared="load()"
			@clear="selection.clear(); refreshPrefs(); sessionId ? router.replace({query: {}}) : load(1); refreshStatus()" />

		<section class="card card-body mb-3">
			<div class="d-flex flex-wrap gap-2 align-items-center">
				<button class="btn btn-sm btn-primary" @click="showCapture = !showCapture" :disabled="!!activeCapture">{{ t("Start session") }}</button>
				<button v-if="activeCapture" type="button" class="btn btn-sm btn-outline-danger" :disabled="busy"
					@click="sessionAction('stop', {id: activeCapture.id})">{{ t("Stop capture") }} · {{ activeCapture.game }}</button>
				<span v-if="activeCapture" role="status" class="small">{{ guide.ready === activeCapture.id ? t("Capture is ready") : t("Waiting for the Collector and test client") }}</span>
				<label class="d-flex align-items-center gap-2">{{ t("Session") }}
					<select class="form-select form-select-sm" :value="sessionId"
						@change="router.replace({query: $event.target.value ? {session: $event.target.value} : {}})">
						<option value="">{{ t("All activity") }}</option>
						<option v-for="item in guide.sessions" :key="item.id" :value="item.id">{{ item.game }} · {{ localTime(item.started_at / 1000) }}</option>
					</select>
				</label>
				<button v-if="gamingSession?.ended_at" class="btn btn-sm btn-outline-danger" :disabled="busy"
					@click="windowConfirmDelete(gamingSession.id)">{{ t("Delete session") }}</button>
			</div>
			<form v-if="showCapture && !activeCapture" class="row g-2 align-items-end mt-1"
				@submit.prevent="sessionAction('start', {game: capture.game, client: JSON.parse(capture.client)})">
				<label class="col-sm-4">{{ t("Game or app name") }}<input v-model.trim="capture.game" class="form-control" required maxlength="120"></label>
				<label class="col-sm-4">{{ t("Test client") }}
					<select v-model="capture.client" class="form-select" required>
						<option value="" disabled>{{ t("Choose a test client.") }}</option>
						<option v-for="peer in guide.clients" :key="clientKey(peer)" :value="clientKey(peer)">{{ peer.name }} ({{ peer.ingress }})</option>
					</select>
				</label>
				<div class="col-auto"><button type="submit" class="btn btn-primary" :disabled="busy || !capture.client || !capture.game">{{ t("Start capture") }}</button></div>
			</form>
			<div v-if="gamingSession" class="row g-2 mt-1 align-items-end">
				<span class="col-12 small">{{ gamingSession.peer_name }} ({{ gamingSession.ingress }}) · {{ localTime(gamingSession.started_at / 1000) }} – {{ gamingSession.ended_at ? localTime(gamingSession.ended_at / 1000) : t("Capture in progress") }}</span>
				<label class="col-sm-5">{{ t("Exclude previous activity (minutes, 0 to show all)") }}
					<input v-model.number="draft.baseline" class="form-control form-control-sm" type="number" min="0" max="129600" @change="applyFilters">
				</label>
				<label class="col-sm-5">{{ t("Show what is new compared with") }}
					<select v-model="draft.compare" class="form-select form-select-sm" @change="applyFilters">
						<option value="">{{ t("No comparison") }}</option>
						<option v-for="item in guide.sessions.filter(item => item.id !== sessionId)" :key="item.id" :value="item.id">{{ item.game }} · {{ localTime(item.started_at / 1000) }}</option>
					</select>
				</label>
				<small class="col-12 text-body-secondary">{{ t("Baseline requires retained activity from before the session") }}</small>
			</div>
		</section>

		<nav class="nav nav-tabs mb-3" :aria-label="t('Destination views')">
			<button v-for="(label, tab) in views" :key="tab" class="nav-link" :class="{active: view === tab}"
				:aria-current="view === tab ? 'page' : undefined" @click="updateQuery(applied, tab)">{{ t(label) }}</button>
		</nav>

		<form class="row g-2 align-items-end mb-3" @submit.prevent="applyFilters">
			<label class="col-sm-6">{{ t("Quick search") }}
				<input ref="searchInput" v-model="draft.search" class="form-control" type="search" maxlength="253"
					:placeholder="t('IP, domain or rule note')" @input="quickSearch">
			</label>
			<label v-if="!sessionId" class="col-sm-3">{{ t("Client") }}
				<select v-model="clientFilter" class="form-select">
					<option value="">{{ t("All clients") }}</option>
					<option v-for="peer in clients" :key="clientKey(peer)" :value="clientKey(peer)">{{ peer.name }} ({{ peer.ingress }})</option>
				</select>
			</label>
			<label class="col-sm-3">{{ t("Time range") }}
				<select v-model="timeFilter" class="form-select">
					<option value="0">{{ t("All time") }}</option><option value="15">{{ t("Last 15 minutes") }}</option>
					<option value="60">{{ t("Last hour") }}</option><option value="1440">{{ t("Last day") }}</option>
					<option value="10080">{{ t("Last week") }}</option><option value="custom">{{ t("Custom") }}</option>
				</select>
			</label>
			<div v-if="timeFilter === 'custom'" class="col-12 d-flex flex-wrap gap-2">
				<label>{{ t("From") }}<input type="datetime-local" class="form-control" :value="dateValue(draft.from)" @change="setDate('from', $event.target.value)"></label>
				<label>{{ t("Until") }}<input type="datetime-local" class="form-control" :value="dateValue(draft.until)" @change="setDate('until', $event.target.value)"></label>
			</div>
			<label class="col-sm-3">{{ t("Protocol") }}
				<select v-model="draft.protocol" class="form-select">
					<option value="">{{ t("Any") }}</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option>
				</select>
			</label>
			<label class="col-sm-3">{{ t("Exact port") }}<input v-model.number="draft.port" type="number" min="0" max="65535" class="form-control"></label>
			<label class="col-sm-3">{{ t("Port from") }}<input v-model.number="draft.portFrom" type="number" min="0" max="65535" class="form-control"></label>
			<label class="col-sm-3">{{ t("Port to") }}<input v-model.number="draft.portTo" type="number" min="0" max="65535" class="form-control"></label>
			<label class="col-sm-3">{{ t("Observed path") }}
				<select v-model="draft.path" class="form-select">
					<option value="">{{ t("All paths") }}</option>
					<option v-if="draft.path && !paths.includes(draft.path)" :value="draft.path">{{ draft.path }}</option>
					<option v-for="path in paths" :key="path" :value="path">{{ path === "main" ? t("Main route") : path }}</option>
				</select>
			</label>
			<label class="col-sm-3">{{ t("Domain contains") }}<input v-model.trim="draft.domain" maxlength="253" type="search" class="form-control"></label>
			<label class="col-sm-3">{{ t("IP or CIDR contains") }}<input v-model.trim="draft.ip" maxlength="43" type="search" class="form-control"></label>
			<label class="col-sm-3">{{ t("Coverage") }}
				<select v-model="draft.coverage" class="form-select">
					<option value="">{{ t("All destinations") }}</option><option value="none">{{ t("Not covered by any rule") }}</option><option value="any">{{ t("Covered by any rule") }}</option>
				</select>
			</label>
			<label class="col-sm-3">{{ t("Covered by rule") }}
				<select v-model="draft.rule" class="form-select">
					<option value="">{{ t("Any") }}</option>
					<option v-for="item in split.rules" :key="item.id" :value="item.id">{{ item.note || item.destination || item.ports }} · {{ item.target }}</option>
				</select>
			</label>
			<label class="col-sm-3">{{ t("Covered by tag") }}
				<select v-model="draft.tag" class="form-select">
					<option value="">{{ t("Any") }}</option><option v-for="item in split.tags" :key="item.id" :value="item.id">{{ item.name }}</option>
				</select>
			</label>
			<label class="col-sm-3">{{ t("Minimum bytes") }}<input v-model.number="draft.minTraffic" type="number" min="0" class="form-control"></label>
			<label class="col-sm-3">{{ t("Minimum connections") }}<input v-model.number="draft.minConnections" type="number" min="0" class="form-control"></label>
			<label class="col-sm-3">{{ t("Minimum clients") }}<input v-model.number="draft.minClients" type="number" min="0" class="form-control"></label>
			<label class="col-sm-3">{{ t("Sort by") }}
				<select v-model="draft.sort" class="form-select">
					<option value="traffic">{{ t("Traffic") }}</option><option value="connections">{{ t("Connections") }}</option>
					<option value="last_seen">{{ t("Last seen") }}</option><option value="first_seen">{{ t("First seen") }}</option>
					<option value="clients">{{ t("Clients") }}</option><option value="ip_count">{{ t("IPs") }}</option>
				</select>
			</label>
			<label v-if="view === 'subnet'" class="col-sm-3">{{ t("IPv4 subnet") }}
				<select v-model="draft.subnet" class="form-select" @change="applyFilters"><option value="24">/24</option><option value="16">/16</option></select>
			</label>
			<div class="col-auto d-flex flex-wrap gap-2 align-items-center">
				<label><input v-model="draft.showIgnored" type="checkbox" class="form-check-input me-1">{{ t("Show ignored destinations") }}</label>
				<button class="btn btn-outline-primary" type="submit">{{ t("Apply filters") }}</button>
				<button class="btn btn-outline-secondary" type="button" @click="updateQuery(initial)">{{ t("Reset filters") }}</button>
			</div>
		</form>

		<div class="d-flex flex-wrap gap-2 mb-3">
			<label class="d-flex gap-2 align-items-center">{{ t("Auto-refresh") }}
				<select v-model.number="autoRefresh" class="form-select form-select-sm">
					<option :value="0">{{ t("Off") }}</option><option :value="5">5s</option><option :value="10">10s</option><option :value="30">30s</option>
				</select>
			</label>
			<button type="button" class="btn btn-sm btn-outline-secondary" :disabled="loading" @click="load()">{{ t("Refresh results") }}</button>
			<button type="button" class="btn btn-sm btn-outline-secondary" :disabled="busy || !total" @click="download('csv')">{{ t("Export CSV") }}</button>
			<button type="button" class="btn btn-sm btn-outline-secondary" :disabled="busy || !total" @click="download('txt')">{{ t("Export TXT") }}</button>
			<button type="button" class="btn btn-sm btn-outline-primary" :disabled="busy || !total" @click="suggest">{{ t("Find suggestions") }}</button>
			<details class="align-self-center">
				<summary>{{ t("Keyboard shortcuts") }}</summary>
				<div class="small"><kbd>/</kbd> {{ t("Focus search") }} · <kbd>Ctrl</kbd>/<kbd>⌘</kbd> + <kbd>A</kbd> {{ t("Select this page") }} · <kbd>Esc</kbd> {{ t("Clear selection or close details") }}</div>
			</details>
		</div>

		<div class="d-flex flex-wrap gap-3 mb-3">
			<details><summary>{{ t("Saved filters") }}</summary>
				<form class="d-flex gap-2 mt-2" @submit.prevent="managePreset('savePreset', preset)">
					<input v-model="preset" class="form-control form-control-sm" :aria-label="t('Preset name')" :placeholder="t('Preset name')" maxlength="120" required>
					<button type="submit" class="btn btn-sm btn-outline-primary" :disabled="busy">{{ t("Save") }}</button>
				</form>
				<div v-for="item in prefs.presets" :key="item.name" class="d-flex gap-2 mt-2">
					<button class="btn btn-sm btn-outline-primary" @click="updateQuery(item.filters, item.view)">{{ item.name }}</button>
					<button class="btn btn-sm btn-outline-danger" @click="managePreset('deletePreset', item.name)">{{ t("Delete") }}</button>
				</div>
			</details>
			<details><summary>{{ t("Ignore list") }} ({{ prefs.ignored.length }})</summary>
				<div v-for="ip in prefs.ignored" :key="ip" class="d-flex gap-2 mt-2"><code>{{ ip }}</code>
					<button class="btn btn-sm btn-outline-secondary" @click="unignore(ip)">{{ t("Restore") }}</button></div>
			</details>
			<details><summary>{{ t("Columns") }}</summary>
				<div v-for="key in order" :key="key" class="d-flex align-items-center gap-2 mt-1">
					<label class="me-auto"><input v-model="hidden" type="checkbox" class="form-check-input me-1" :value="key" :disabled="key === 'label'">
						{{ t("Hide") }} {{ t(columns[key]) }}</label>
					<input v-model.number="widths[key]" type="number" :aria-label="t('Column width') + ' ' + t(columns[key])"
						:min="60" :max="800" placeholder="px" class="form-control form-control-sm" style="width: 5rem">
					<button class="btn btn-sm btn-outline-secondary" :aria-label="t('Move up')" @click="moveColumn(key, -1)">↑</button>
					<button class="btn btn-sm btn-outline-secondary" :aria-label="t('Move down')" @click="moveColumn(key, 1)">↓</button>
				</div>
			</details>
		</div>

		<section v-if="suggestions" class="card card-body mb-3">
			<h3 class="h6">{{ t("Suggested matches") }}</h3>
			<p v-if="!suggestions.length" class="text-body-secondary mb-0">{{ t("No subnet or port has enough distinct IPs") }}</p>
			<div v-for="item in suggestions" :key="refKey(item.ref)" class="border-top py-2">
				<div class="d-flex flex-wrap gap-2 align-items-center">
					<code>{{ item.match.destination || item.match.protocol.toUpperCase() + '/' + item.match.ports }}</code>
					<span>{{ item.ipCount }} {{ t("observed IPs") }} · {{ size(item.traffic) }}<template v-if="item.share !== null"> · {{ item.share }}% {{ t("of that subnet's observed traffic") }}</template></span>
					<button class="btn btn-sm btn-outline-secondary" @click="toggleMembers(item.ref)">{{ t("Show matching rows") }}</button>
					<button class="btn btn-sm btn-outline-primary" :disabled="!!item.rejected" @click="openRule('Create new rule', [item.ref], item.match)">{{ t("Preview rule") }}</button>
				</div>
				<p v-if="item.rejected" class="small text-warning-emphasis mb-0">{{ t("Rejected") }} · {{ item.rejected }}</p>
				<div v-if="expanded.has(refKey(item.ref))" class="mt-2">
					<ExplorerTable view="flat" :rows="expanded.get(refKey(item.ref)).rows" :columns="flatColumns" :widths="widths" :selection="selection" :expanded="expanded" :clients="clients"
						@select="changeSelection" @all="changeSelection" @detail="detail" />
					<button class="btn btn-sm btn-outline-secondary me-1" :disabled="expanded.get(refKey(item.ref)).page <= 1"
						@click="loadMembers(item.ref, expanded.get(refKey(item.ref)).page - 1)">{{ t("Previous") }}</button>
					<button class="btn btn-sm btn-outline-secondary" :disabled="expanded.get(refKey(item.ref)).page * pageSize >= expanded.get(refKey(item.ref)).total"
						@click="loadMembers(item.ref, expanded.get(refKey(item.ref)).page + 1)">{{ t("Next") }}</button>
				</div>
			</div>
		</section>

		<div v-if="selection.size" class="position-sticky top-0 z-2 bg-body border rounded p-2 mb-2 d-flex flex-wrap gap-2 align-items-center">
			<span>{{ selection.size }} {{ t("selected rows or groups") }}</span>
			<button type="button" class="btn btn-sm btn-outline-primary" @click="openRule('Add to rule')">{{ t("Add to rule") }}</button>
			<button type="button" class="btn btn-sm btn-primary" @click="openRule('Create new rule')">{{ t("Create new rule") }}</button>
			<button type="button" class="btn btn-sm btn-outline-primary" @click="openRule('Add to tag')">{{ t("Add to tag") }}</button>
			<button type="button" class="btn btn-sm btn-outline-secondary" :disabled="busy" @click="ignore()">{{ t("Ignore") }}</button>
			<button type="button" class="btn btn-sm btn-outline-secondary" @click="selection.clear()">{{ t("Clear selection") }}</button>
		</div>

		<div v-if="rule" ref="ruleArea">
		<RuleDialog :mode="rule.mode" :split="split" :session="rule.analyticsFilters ? null : gamingSession" :count="rule.refs.length" :suggestion="rule.match"
			:initial="{ingress: (rule.analyticsFilters || applied).client?.[0], peer: (rule.analyticsFilters || applied).client?.[1]}" :busy="busy" :preview="preview" :error="ruleError"
			@preview="ruleAction('preview', $event)" @apply="ruleAction('apply', $event)" @invalidate="preview = null" @close="rule = null" />
		</div>

		<ExplorerTable v-if="rows.length" :view="view" :rows="rows" :columns="shown" :widths="widths" :selection="selection"
			:expanded="expanded" :clients="clients" :rules="split.rules"
			@select="changeSelection" @all="changeSelection" @detail="detail" @expand="toggleMembers" @drill="drill">
			<template #members="{group, state}">
				<div class="d-flex gap-2 align-items-center mb-2">
					<button class="btn btn-sm btn-outline-primary" @click="changeSelection(group, !selection.has(refKey(group)))">
						{{ t(selection.has(refKey(group)) ? "Clear group selection" : "Select all in this group") }}
					</button>
					<span v-if="state.loading" class="small">{{ t("Loading…") }}</span>
					<span v-if="state.error" class="small text-danger">{{ state.error }}</span>
				</div>
				<ExplorerTable view="flat" :rows="state.rows" :columns="flatColumns" :widths="widths" :selection="selection" :expanded="expanded" :clients="clients"
					:rules="split.rules" :inherited="selection.has(refKey(group))"
					@select="changeSelection" @all="changeSelection" @detail="detail" />
				<button class="btn btn-sm btn-outline-secondary me-1" :disabled="state.page <= 1 || state.loading"
					@click="loadMembers(group, state.page - 1)">{{ t("Previous") }}</button>
				<button class="btn btn-sm btn-outline-secondary" :disabled="state.page * pageSize >= state.total || state.loading"
					@click="loadMembers(group, state.page + 1)">{{ t("Next") }}</button>
			</template>
		</ExplorerTable>
		<p v-else class="text-body-secondary">{{ loading ? t("Loading…") : t("No destinations match the current filters") }}</p>
		<footer class="d-flex flex-wrap align-items-center gap-2 py-2" aria-live="polite">
			<span>{{ total.toLocaleString() }} {{ t("results") }}<template v-if="duration !== null"> · {{ duration }} ms</template></span>
			<button class="btn btn-sm btn-outline-secondary" :disabled="page <= 1 || loading" @click="load(page - 1)">{{ t("Previous") }}</button>
			<span>{{ page }} / {{ pages }}</span>
			<button class="btn btn-sm btn-outline-secondary" :disabled="page >= pages || loading" @click="load(page + 1)">{{ t("Next") }}</button>
		</footer>

		<div v-if="drawer" class="position-fixed top-0 start-0 w-100 h-100 z-3" aria-hidden="true" @click="drawer = null"></div>
		<aside v-if="drawer" class="explorer-drawer bg-body shadow border p-3 overflow-auto" role="dialog" :aria-label="t('Destination details')">
			<div class="d-flex justify-content-between align-items-center mb-2">
				<h3 class="h5 mb-0">{{ t("Destination details") }}</h3>
				<button ref="drawerClose" type="button" class="btn-close" :aria-label="t('Close')" @click="drawer = null"></button>
			</div>
			<p v-if="drawer.loading">{{ t("Loading…") }}</p>
			<p v-if="drawer.error" class="text-danger">{{ drawer.error }}</p>
			<template v-if="drawer.data">
				<h4 class="h6"><code>{{ drawer.data.ip }}</code></h4>
				<div class="d-flex flex-wrap gap-1 mb-3">
					<button class="btn btn-sm btn-outline-primary" @click="openRule('Add to rule', [drawer.ref]); drawer = null">{{ t("Add to rule") }}</button>
					<button class="btn btn-sm btn-outline-primary" @click="openRule('Add to tag', [drawer.ref]); drawer = null">{{ t("Add to tag") }}</button>
					<button class="btn btn-sm btn-outline-secondary" @click="ignore([drawer.ref])">{{ t("Ignore") }}</button>
					<button class="btn btn-sm btn-outline-secondary" @click="copy(drawer.data.ip)">{{ t("Copy IP") }}</button>
					<button class="btn btn-sm btn-outline-secondary" @click="copy(drawer.data.ip + (drawer.data.ip.includes(':') ? '/128' : '/32'))">{{ t("Copy as CIDR") }}</button>
				</div>
				<dl>
					<dt>{{ t("First seen") }} / {{ t("Last seen") }}</dt><dd>{{ localTime(drawer.data.first_seen) }} / {{ localTime(drawer.data.last_seen) }}</dd>
					<dt>{{ t("Last observed path") }}</dt><dd>{{ drawer.data.latestPath || '—' }}</dd>
					<dt v-if="drawer.data.paths.length > 1">{{ t("Observed path") }}</dt><dd v-if="drawer.data.paths.length > 1">{{ drawer.data.paths.join(', ') }}</dd>
					<dt>{{ t("Domains") }}</dt><dd class="text-break">{{ drawer.data.domains.join(', ') || '—' }}</dd>
					<dt>{{ t("Clients") }}</dt><dd>{{ drawer.data.clients.map(peer => peer.name + ' (' + peer.ingress + ')').join(', ') || '—' }}</dd>
					<dt>{{ t("Coverage") }}</dt>
					<dd><RouterLink v-for="item in drawer.data.rules" :key="item.rule_id" :to="{name: 'Split Tunnel Rules', query: {rule: item.rule_id}}"
						class="badge text-bg-primary me-1">{{ item.note || t("Covered") }}</RouterLink><span v-if="!drawer.data.rules.length">—</span></dd>
				</dl>
				<h4 class="h6">{{ t("Traffic over time") }}</h4>
				<div v-if="drawer.data.series.length" role="img" :aria-label="t('Traffic per minute')" class="d-flex align-items-end gap-1 border-bottom mb-3" style="height: 5rem">
					<div v-for="point in drawer.data.series" :key="point.bucket" class="bg-primary flex-fill"
						:title="localTime(point.bucket) + ' · ' + size(point.traffic)" :style="{height: Math.max(3, point.traffic / chartMax * 100) + '%'}"></div>
				</div>
				<p v-else class="text-body-secondary">{{ t("No retained minute samples") }}</p>
				<h4 class="h6">{{ t("Ports and protocols") }}</h4>
				<ul class="list-unstyled">
					<li v-for="item in drawer.data.breakdown" :key="item.protocol + item.port"><code>{{ item.protocol.toUpperCase() }}/{{ item.port }}</code> · {{ item.connections }} {{ t("Connections") }} · {{ size(item.traffic) }}</li>
				</ul>
			</template>
		</aside>
	</section>
</template>

<style scoped>
.explorer-drawer {
	position: fixed;
	inset-block: 0;
	inset-inline-end: 0;
	z-index: 1045;
	width: min(100%, 30rem);
}
</style>
