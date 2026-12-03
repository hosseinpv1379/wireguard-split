<script setup>
import {computed, ref, watch} from "vue";
import SplitTunnelTagPicker from "@/components/configurationComponents/splitTunnelTagPicker.vue";
import {useExplorerText} from "./text.js";

const {t} = useExplorerText();
const props = defineProps({initial: Object, split: Object, mode: String, suggestion: Object,
	count: Number, busy: Boolean, preview: Object, error: String, session: Object});
const emit = defineEmits(["close", "preview", "apply", "invalidate"]);
const interfaces = computed(() => props.split.interfaces ?? {});
const ingresses = computed(() => Object.keys(interfaces.value).filter(name => interfaces.value[name].managed));
const chosen = ref("");
const tag = ref("");
const tagDraft = ref({name: "", note: "", color: ""});
const form = ref({ingress: props.session?.ingress ?? props.initial?.ingress ?? ingresses.value[0] ?? "",
	target: "", scope: props.session || props.initial?.peer ? "selected" : "all",
	peers: props.session ? [props.session.peer] : props.initial?.peer ? [props.initial.peer] : [],
	enabled: true, note: "", type: props.suggestion?.type ?? "ip",
	protocol: props.suggestion?.protocol ?? "", ports: props.suggestion?.ports ?? "", confirm_ports: false});
const peers = computed(() => Object.values(interfaces.value[form.value.ingress]?.peers ?? {}));
const targets = computed(() => Object.keys(interfaces.value).filter(name => name !== form.value.ingress));
watch([form, chosen, tag, tagDraft], () => emit("invalidate"), {deep: true});

function useExisting() {
	const rule = props.split.rules?.find(item => item.id === chosen.value);
	if (!rule) return;
	tag.value = "inherit";
	form.value = {...form.value, ingress: rule.ingress, target: rule.target, scope: rule.scope,
		peers: [...rule.peers], enabled: rule.enabled, note: rule.note, type: rule.type ?? "ip",
		protocol: rule.protocol ?? "", ports: rule.ports ?? "", confirm_ports: false};
}

function changeType() {
	form.value.confirm_ports = false;
	if (form.value.type !== "port") {
		form.value.protocol = "";
		form.value.ports = "";
	}
}

function submit(action) {
	const payload = {...form.value};
	if (payload.type !== "port") {
		delete payload.ports;
		delete payload.protocol;
		delete payload.confirm_ports;
	}
	if (payload.type === "ip" && props.suggestion?.destination) payload.destination = props.suggestion.destination;
	if (chosen.value) payload.existing = chosen.value;
	if (tag.value === "new") payload.new_tag = {...tagDraft.value, color: tagDraft.value.color || null};
	else if (tag.value !== "inherit") payload.tag_id = tag.value || null;
	emit(action, payload);
}
</script>

<template>
	<form class="card card-body mb-3 shadow-sm" @submit.prevent="submit('preview')">
		<div class="d-flex justify-content-between gap-2">
			<h3 class="h5">{{ t(mode) }}</h3>
			<button class="btn-close" type="button" :aria-label="t('Close')" @click="emit('close')"></button>
		</div>
		<p class="text-body-secondary">{{ count }} {{ t("selected rows or groups") }}</p>
		<div class="row g-2">
			<label v-if="mode === 'Add to rule'" class="col-12">{{ t("Existing rule") }}
				<select v-model="chosen" required class="form-select" @change="useExisting">
					<option value="" disabled>{{ t("Choose a rule") }}</option>
					<option v-for="rule in split.rules" :key="rule.id" :value="rule.id">
						{{ rule.destination || t('Any public destination') }} {{ rule.protocol }} {{ rule.ports }} · {{ rule.target }} · {{ rule.note }}
					</option>
				</select>
				<small class="text-body-secondary">{{ t("New matches inherit the selected rule settings") }}</small>
			</label>
			<label class="col-md-4">{{ t("Rule type") }}
				<select v-model="form.type" class="form-select" @change="changeType">
					<option value="ip">{{ t("IP or CIDR") }}</option>
					<option value="ip-port">{{ t("IP and ports") }}</option>
					<option value="port">{{ t("Ports only") }}</option>
				</select>
			</label>
			<label class="col-md-4">{{ t("Client interface") }}
				<select v-model="form.ingress" required class="form-select" @change="form.peers = []; if (form.ingress === form.target) form.target = ''">
					<option value="" disabled>{{ t("Choose an interface") }}</option>
					<option v-for="name in ingresses" :key="name">{{ name }}</option>
				</select>
			</label>
			<label class="col-md-4">{{ t("Target interface") }}
				<select v-model="form.target" required class="form-select">
					<option value="" disabled>{{ t("Choose an interface") }}</option>
					<option v-for="name in targets" :key="name" :value="name">{{ name }} ({{ interfaces[name].up ? t('Up') : t('Down') }})</option>
				</select>
			</label>
			<template v-if="form.type === 'port'">
				<label class="col-md-4">{{ t("Protocol") }}
					<select v-model="form.protocol" class="form-select" @change="form.confirm_ports = false">
						<option value="">{{ t("Use observed protocol") }}</option>
						<option value="tcp">TCP</option><option value="udp">UDP</option><option value="both">TCP + UDP</option>
					</select>
				</label>
				<label class="col-md-8">{{ t("Destination ports") }}
					<input v-model.trim="form.ports" maxlength="384" class="form-control" placeholder="27000-27050" @input="form.confirm_ports = false">
				</label>
				<div class="col-12"><div class="alert alert-warning mb-0">
					<p class="mb-1">{{ t("Port-only rules can also route unrelated traffic on those ports") }}</p>
					<label><input v-model="form.confirm_ports" class="form-check-input me-2" type="checkbox">
						{{ t("I understand and allow ports 53, 80 and 443 in this match") }}</label>
				</div></div>
			</template>
			<p v-if="form.type === 'ip' && suggestion?.destination" class="col-12 mb-0">{{ t("Resulting CIDR") }} <code>{{ suggestion.destination }}</code></p>
			<label class="col-md-4">{{ t("Scope") }}
				<select v-model="form.scope" class="form-select" @change="form.peers = []">
					<option value="all">{{ t("All clients") }}</option>
					<option value="selected">{{ t("Selected clients") }}</option>
				</select>
			</label>
			<label class="col-md-8">{{ t("Note") }}<input v-model="form.note" maxlength="1024" class="form-control"></label>
			<fieldset v-if="form.scope === 'selected'" class="col-12">
				<legend class="fs-6">{{ t("Clients") }}</legend>
				<div class="border rounded p-2 overflow-auto" style="max-height: 9rem">
					<label v-for="peer in peers" :key="peer.id" class="d-block">
						<input v-model="form.peers" type="checkbox" class="form-check-input me-2" :value="peer.id">{{ peer.name }}
					</label>
				</div>
			</fieldset>
			<div class="col-12">
				<SplitTunnelTagPicker v-model="tag" v-model:draft="tagDraft" :tags="split.tags ?? []" :inherit="Boolean(chosen)" />
			</div>
		</div>
		<div v-if="error" class="alert alert-danger mt-3" role="alert">{{ error }}</div>
		<div v-if="preview" class="card card-body mt-3">
			<strong>{{ t("Dry run") }}</strong>
			<div>{{ preview.added }} {{ t("matches to add") }} · {{ preview.ipCount }} IP/CIDR · {{ preview.portCount }} {{ t("protocol and port pairs") }}</div>
			<div>{{ preview.duplicates }} {{ t("duplicates skipped") }} · {{ preview.rejected }} {{ t("rejected") }}</div>
			<ul v-if="preview.sample.length" class="small mb-1">
				<li v-for="match in preview.sample" :key="JSON.stringify(match)"><code>{{ match.destination || t("Any public destination") }} {{ match.protocol }} {{ match.ports }}</code></li>
			</ul>
			<ul v-if="preview.reasons.length" class="small text-danger mb-0">
				<li v-for="item in preview.reasons" :key="JSON.stringify(item)"><code>{{ item.match.destination }} {{ item.match.protocol }} {{ item.match.ports }}</code> · {{ item.reason }}</li>
			</ul>
		</div>
		<div class="d-flex flex-wrap gap-2 mt-3">
			<button type="submit" class="btn btn-outline-primary" :disabled="busy || (form.scope === 'selected' && !form.peers.length)
				|| (mode === 'Add to tag' && !tag)">{{ t("Preview changes") }}</button>
			<button type="button" class="btn btn-primary" :disabled="busy || !preview?.added" @click="submit('apply')">{{ t("Confirm and apply") }}</button>
		</div>
	</form>
</template>
