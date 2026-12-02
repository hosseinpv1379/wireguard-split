<script setup>
import {computed} from "vue";
import {formatPolicyBytes} from "@/utilities/peerPolicy.js";

const props = defineProps({policy: Object});
const percent = computed(() => props.policy?.quota_bytes
	? Math.min(100, props.policy.used_bytes * 100 / props.policy.quota_bytes) : 0);
const days = computed(() => Math.ceil((props.policy.expires_at * 1000 - Date.now()) / 86400000));
</script>

<template>
	<div v-if="policy && (policy.quota_bytes || policy.expires_at || policy.disabled_reason)" class="small my-2">
		<div v-if="policy.quota_bytes">
			<div class="text-body-secondary">{{ formatPolicyBytes(policy.used_bytes) }} / {{ formatPolicyBytes(policy.quota_bytes) }}</div>
			<div class="progress mt-1" role="progressbar" aria-label="Traffic quota used"
				:aria-valuenow="Math.round(percent)" aria-valuemin="0" aria-valuemax="100">
				<div class="progress-bar" :class="{'bg-danger': percent > 90}" :style="{width: percent + '%'}"></div>
			</div>
		</div>
		<div class="d-flex flex-wrap gap-2 mt-1 align-items-center">
			<span v-if="policy.expires_at" class="text-body-secondary" :title="new Date(policy.expires_at * 1000).toLocaleString()">
				{{ policy.expires_at * 1000 <= Date.now() ? 'Expired' : days + (days === 1 ? ' day left' : ' days left') }}
			</span>
			<span v-if="policy.disabled_reason" class="badge text-bg-danger">
				{{ policy.disabled_reason === 'quota' ? 'Disabled by quota' : 'Disabled by expiry' }}
			</span>
		</div>
	</div>
</template>
