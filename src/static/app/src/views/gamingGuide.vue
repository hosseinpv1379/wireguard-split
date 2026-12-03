<script setup>
import {computed, nextTick, onMounted, onUnmounted, ref} from "vue";
import {DashboardConfigurationStore} from "@/stores/DashboardConfigurationStore.js";
import {fetchGet, fetchPost} from "@/utilities/fetch.js";

const endpoint = "/api/gamingGuide";
const store = DashboardConfigurationStore();
const t = key => store.Locale?.[key] || key;
const persian = computed(() => store.Configuration?.Server?.dashboard_language === "fa-IR"
	|| store.Locale?.["Gaming Guide"] === "راهنمای بازی");
const guide = ref(null);
const showCapture = ref(false);
const gameInput = ref(null);
const game = ref("");
const peer = ref("");
const busy = ref(false);
const error = ref("");
const active = computed(() => guide.value?.sessions.find(session => session.ended_at === null));
const ready = computed(() => active.value && guide.value?.ready === active.value.id);
let timer;
let polling = false;

const steps = [
	"Pick one test client and pause downloads or other apps on that device",
	"Start a named capture below and wait until it is ready, or enable the Destination Collector for a short test",
	"Open the game, join a match and play long enough to establish connections",
	"Close the game, allow time for connections to expire, then stop the capture or turn off the Collector",
	"Open the session results, or filter Collected Destinations by that client and time window, then sort by Traffic"
];

function formatTime(ms) {
	return new Date(ms).toLocaleString(persian.value ? "fa-IR" : undefined);
}

async function refresh() {
	if (polling) return;
	polling = true;
	try {
		await fetchGet(endpoint, {}, result => {
			if (!result.status) {
				error.value = result.message;
				return;
			}
			guide.value = result.data;
		});
	} finally {
		polling = false;
	}
}

async function openCapture(title = "") {
	showCapture.value = true;
	game.value = title;
	await nextTick();
	gameInput.value?.focus();
}

async function change(action, data) {
	if (busy.value) return;
	busy.value = true;
	error.value = "";
	try {
		await fetchPost(`${endpoint}/session/${action}`, data, result => {
			if (!result.status) {
				error.value = result.message;
				return;
			}
			if (action === "start") showCapture.value = false;
			if (action === "start" || action === "stop") {
				const saved = result.data;
				guide.value.sessions = [saved, ...guide.value.sessions.filter(item => item.id !== saved.id)];
			} else {
				guide.value.sessions = guide.value.sessions.filter(item => item.id !== data.id);
			}
		});
		await refresh();
	} finally {
		busy.value = false;
	}
}

function startCapture() {
	if (!peer.value || !game.value.trim()) return;
	return change("start", {game: game.value.trim(), client: JSON.parse(peer.value)});
}

function remove(session) {
	if (window.confirm(t("Delete this gaming session and its captured destinations?"))) {
		return change("delete", {id: session.id, confirm: true});
	}
}

onMounted(() => {
	refresh();
	timer = setInterval(refresh, 3000);
});
onUnmounted(() => clearInterval(timer));
</script>

<template>
	<section class="container-fluid py-3" :dir="persian ? 'rtl' : 'ltr'">
		<h2 class="h4 mb-3">{{ t("Gaming Guide") }}</h2>
		<div v-if="error" class="alert alert-danger" role="alert">{{ t(error) }}</div>

		<section class="card card-body mb-3">
			<h3 class="h5">{{ t("Find a game's destinations") }}</h3>
			<ol class="mb-2">
				<li v-for="step in steps" :key="step" class="mb-1">{{ t(step) }}</li>
			</ol>
			<p class="mb-2">{{ t("Protocol and port identify the remote connection. Compare several matches because game ports and servers can vary.") }}</p>
			<p class="mb-2">{{ t("The Domains column shows names learned from the tunnel DNS. Use them as clues alongside the IP, port and traffic. Shared CDN addresses and unrelated apps can appear in the results.") }}</p>
			<p class="small text-body-secondary mb-0">{{ t("Traffic counters may be incomplete while connections are open. Compare connection counts as well.") }}</p>
		</section>

		<section class="card card-body mb-3">
			<div class="d-flex flex-wrap gap-2 justify-content-between align-items-center mb-2">
				<h3 class="h5 mb-0">{{ t("Gaming sessions") }}</h3>
				<button type="button" class="btn btn-primary" :disabled="!guide || !!active || busy" @click="openCapture()">
					{{ t("Capture session for a game") }}
				</button>
			</div>
			<p class="small text-body-secondary">{{ t("A capture records new public connections from one client and stops automatically after one hour.") }}</p>
			<div v-if="active" class="alert alert-info d-flex flex-wrap gap-2 align-items-center">
				<strong>{{ active.game }}</strong>
				<span>{{ active.peer_name }} ({{ active.ingress }})</span>
				<span role="status">{{ ready ? t("Capture is ready") : t("Waiting for the Collector and test client") }}</span>
				<button type="button" class="btn btn-sm btn-outline-primary ms-auto" :disabled="busy" @click="change('stop', {id: active.id})">
					{{ t("Stop capture") }}
				</button>
			</div>
			<p v-if="active && guide?.error" class="text-danger" role="status">{{ guide.error }}</p>
			<form v-if="showCapture && !active" class="row g-2 align-items-end mb-3" @submit.prevent="startCapture">
				<label class="col-sm-5">{{ t("Game name") }}
					<input ref="gameInput" v-model="game" list="gaming-guide-game-names" required maxlength="120" class="form-control">
					<datalist id="gaming-guide-game-names">
						<option v-for="item in guide?.games" :key="item.id" :value="item.name"></option>
					</datalist>
				</label>
				<label class="col-sm-5">{{ t("Test client") }}
					<select v-model="peer" class="form-select" required>
						<option disabled value="">{{ t("Choose a test client.") }}</option>
						<option v-for="client in guide?.clients" :key="JSON.stringify([client.ingress, client.peer])"
							:value="JSON.stringify([client.ingress, client.peer])">{{ client.name }} ({{ client.ingress }})</option>
					</select>
				</label>
				<div class="col-auto d-flex gap-2">
					<button class="btn btn-primary" :disabled="busy || !peer || !game.trim()">{{ t("Start capture") }}</button>
					<button type="button" class="btn btn-outline-secondary" :disabled="busy" @click="showCapture = false">{{ t("Cancel") }}</button>
				</div>
				<small v-if="!guide?.clients.length" class="text-body-secondary">{{ t("No clients are available for capture") }}</small>
			</form>

			<div v-if="guide?.sessions.length" class="table-responsive">
				<table class="table align-middle mb-0">
					<thead><tr>
						<th scope="col">{{ t("Game") }}</th><th scope="col">{{ t("Test client") }}</th>
						<th scope="col">{{ t("Started") }}</th><th scope="col">{{ t("Ended") }}</th><th scope="col">{{ t("Actions") }}</th>
					</tr></thead>
					<tbody><tr v-for="session in guide.sessions" :key="session.id">
						<td>{{ session.game }}</td><td>{{ session.peer_name }} ({{ session.ingress }})</td>
						<td>{{ formatTime(session.started_at) }}</td>
						<td>{{ session.ended_at ? formatTime(session.ended_at) : t("Capture in progress") }}</td>
						<td><div class="d-flex gap-2">
							<RouterLink :to="{name: 'Collected Destinations', query: {session: session.id}}" class="btn btn-sm btn-outline-primary">
								{{ t("View destinations") }}
							</RouterLink>
							<button type="button" class="btn btn-sm btn-outline-danger" :disabled="busy || !session.ended_at" @click="remove(session)">
								{{ t("Delete") }}
							</button>
						</div></td>
					</tr></tbody>
				</table>
			</div>
			<p v-else-if="guide" class="text-body-secondary mb-0">{{ t("No gaming sessions yet") }}</p>
		</section>

		<section v-if="guide">
			<h3 class="h5">{{ t("Game port references") }}</h3>
			<p class="text-body-secondary">{{ t("Publisher port lists may include launcher, voice or platform services. Use a capture to confirm the ports for your match.") }}</p>
			<div class="row g-3">
				<div v-for="item in guide.games" :key="item.id" class="col-md-6">
					<article class="card card-body h-100">
						<div class="d-flex flex-wrap align-items-center gap-2 mb-2">
							<h4 class="h6 mb-0">{{ item.name }}</h4>
							<span class="badge" :class="item.confidence === 'verified' ? 'text-bg-success' : 'text-bg-secondary'">
								{{ t(item.confidence === "verified" ? "Verified" : "Unverified") }}
							</span>
						</div>
						<ul v-if="item.protocols.length" class="list-unstyled mb-2">
							<li v-for="entry in item.protocols" :key="entry.protocol">
								<code dir="ltr">{{ entry.protocol.toUpperCase() }}<template v-if="entry.ports.length"> {{ entry.ports.join(', ') }}</template></code>
								<span v-if="!entry.ports.length"> · {{ t("No verified port list") }}</span>
							</li>
						</ul>
						<p v-else class="mb-2">{{ t("No verified port list") }}</p>
						<p class="text-body-secondary mb-2">{{ item.notes[persian ? "fa" : "en"] }}</p>
						<a v-if="item.source" :href="item.source" target="_blank" rel="noopener noreferrer" class="align-self-start mb-3">{{ t("Publisher source") }}</a>
						<div class="d-flex flex-wrap gap-2 mt-auto">
							<button type="button" class="btn btn-sm btn-outline-primary" :disabled="!!active || busy" @click="openCapture(item.name)">
								{{ t("Capture session for a game") }}
							</button>
							<RouterLink v-if="item.confidence === 'verified' && item.protocols.some(entry => entry.ports.length)"
								:to="{name: 'Split Tunnel Rules', query: {game: item.id}}" class="btn btn-sm btn-outline-secondary">
								{{ t("Create split rule from this") }}
							</RouterLink>
							<button v-else type="button" class="btn btn-sm btn-outline-secondary" disabled>{{ t("Create split rule from this") }}</button>
						</div>
						<small v-if="item.confidence !== 'verified'" class="text-body-secondary mt-2">{{ t("No verified port list") }}</small>
					</article>
				</div>
			</div>
		</section>
	</section>
</template>
