<script setup>
const match = defineModel({type: Object, required: true});
defineProps({allowPortOnly: {type: Boolean, default: true}, mtu: Number});

function changeType() {
	match.value.confirm_ports = false;
	if (match.value.type === "ip") {
		match.value.protocol = "";
		match.value.ports = "";
	} else if (!match.value.protocol) {
		match.value.protocol = "udp";
	}
}
</script>

<template>
	<label class="col-md-4">Rule type
		<select v-model="match.type" class="form-select mt-1" @change="changeType">
			<option value="ip">IP / CIDR only</option>
			<option value="ip-port">IP / CIDR and ports</option>
			<option v-if="allowPortOnly" value="port">Ports only</option>
		</select>
	</label>
	<template v-if="match.type !== 'ip'">
		<label class="col-md-4">Protocol
			<select v-model="match.protocol" required class="form-select mt-1" @change="match.confirm_ports = false">
				<option value="tcp">TCP</option><option value="udp">UDP</option><option value="both">TCP and UDP</option>
			</select>
		</label>
		<label class="col-md-4">Destination ports
			<input v-model.trim="match.ports" required maxlength="384" class="form-control mt-1" placeholder="27000-27050,3074" @input="match.confirm_ports = false">
		</label>
		<div v-if="match.type === 'port'" class="col-12">
			<div class="alert alert-warning mb-0">
				<p class="mb-1">This sends ALL traffic on these ports to the tunnel, including non-game traffic.</p>
				<label>
					<input v-model="match.confirm_ports" type="checkbox" class="form-check-input me-2">
					I understand and allow ports 53, 80 and 443 in this match.
				</label>
				<p class="mb-0 mt-1 small">SSH, panel and WireGuard listen ports are always protected.</p>
			</div>
		</div>
		<p v-if="mtu" class="col-12 small text-body-secondary mb-0">
			Target MTU {{ mtu }}. TCP MSS is clamped from the target MTU. For UDP fragmentation or lag,
			check the path MTU and consider a lower MTU for this target interface.
		</p>
	</template>
</template>
