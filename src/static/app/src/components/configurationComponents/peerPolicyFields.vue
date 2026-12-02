<script setup>
import {localDateTime} from "@/utilities/peerPolicy.js";

const draft = defineModel({type: Object, required: true});
defineProps({quota: {type: Boolean, default: true}, expiry: {type: Boolean, default: true}, disabled: Boolean});

function addDays(days) {
	const date = new Date(Math.max(Date.now(), new Date(draft.value.expiry).getTime() || 0));
	date.setDate(date.getDate() + days);
	draft.value.expiry = localDateTime(date);
}
</script>

<template>
	<fieldset class="row g-2" :disabled="disabled">
		<div v-if="quota" class="col-md-5">
			<label class="d-block">Traffic limit
				<input v-model="draft.amount" type="number" min="0" step="any" class="form-control mt-1"
					placeholder="Unlimited" @input="draft.invalidAmount = $event.target.validity.badInput">
			</label>
			<select v-model="draft.unit" class="form-select mt-1" aria-label="Traffic unit">
				<option>MB</option><option>GB</option><option>TB</option>
			</select>
		</div>
		<div v-if="expiry" class="col-md-7">
			<label class="d-block">Expiry
				<input v-model="draft.expiry" type="datetime-local" class="form-control mt-1">
			</label>
			<div class="d-flex gap-2 mt-1">
				<button type="button" class="btn btn-sm btn-outline-secondary" @click="addDays(30)">+30 days</button>
				<button type="button" class="btn btn-sm btn-outline-secondary" @click="addDays(90)">+90 days</button>
				<button v-if="draft.expiry" type="button" class="btn btn-sm btn-outline-secondary" @click="draft.expiry = ''">Clear</button>
			</div>
		</div>
	</fieldset>
</template>
