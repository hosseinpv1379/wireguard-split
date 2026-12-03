<script setup>
import {columns, clientKey, refKey, useExplorerText} from "./text.js";

const {t, relative, localTime, size} = useExplorerText();
const props = defineProps({view: String, rows: Array, columns: Array, widths: Object,
	selection: Map, expanded: Map, clients: Array, rules: Array, inherited: Boolean});
const emit = defineEmits(["select", "all", "expand", "detail", "drill"]);
const ref = row => ({view: props.view, key: row.key});
const id = row => refKey(ref(row));
const isSelected = row => props.inherited || props.selection.has(id(row));
const ruleLabel = id => props.rules?.find(rule => rule.id === id)?.note || t("Covered");
function label(row) {
	if (props.view === "flat") return `${row.key[0]}${row.key[1] ? " · " + row.key[1].toUpperCase() : ""}${row.key[2] ? "/" + row.key[2] : ""}`;
	if (props.view === "port") return `${row.key[0].toUpperCase()}${row.key[1] ? "/" + row.key[1] : ""}`;
	if (props.view === "client") {
		const key = JSON.stringify(row.key);
		const peer = props.clients?.find(client => clientKey(client) === key);
		return `${peer?.name ?? row.key[1]} (${row.key[0]})`;
	}
	return row.key[0];
}
</script>

<template>
	<div class="table-responsive">
		<table class="table table-sm align-middle">
			<thead>
				<tr>
					<th scope="col"><input type="checkbox" class="form-check-input" :aria-label="t('Select this page')"
						:checked="rows.length > 0 && rows.every(isSelected)" :disabled="inherited"
						@change="emit('all', rows.map(ref), $event.target.checked)"></th>
					<th v-for="key in props.columns" :key="key" scope="col" :style="{minWidth: widths[key] ? widths[key] + 'px' : ''}">{{ t(columns[key]) }}</th>
					<th v-if="view === 'client'" scope="col">{{ t("Actions") }}</th>
				</tr>
			</thead>
			<tbody>
				<template v-for="row in rows" :key="id(row)">
					<tr>
						<td><input type="checkbox" class="form-check-input" :aria-label="t('Select') + ' ' + label(row)"
							:checked="isSelected(row)" :disabled="inherited" @change="emit('select', ref(row), $event.target.checked)"></td>
						<td v-for="key in props.columns" :key="key">
							<template v-if="key === 'label'"><button class="btn btn-link p-0 text-start text-break"
								:aria-expanded="view === 'flat' ? undefined : expanded.has(id(row))"
								@click="emit(view === 'flat' ? 'detail' : 'expand', ref(row))">{{ label(row) }}</button>
							<small v-if="key === 'label' && (row.country || row.asn)" class="d-block text-body-secondary">{{ [row.country, row.asn].filter(Boolean).join(' · ') }}</small></template>
							<span v-else-if="key === 'traffic'">{{ size(row.traffic) }}</span>
							<span v-else-if="key === 'first_seen' || key === 'last_seen'" :title="localTime(row[key])">{{ relative(row[key]) }}</span>
							<span v-else-if="key === 'domains'">{{ row.domains?.join(', ') || (row.ptr ? row.ptr + ' (PTR)' : '—') }}<small v-if="row.domainCount > 3"> +{{ row.domainCount - 3 }}</small></span>
							<span v-else-if="key === 'paths'">{{ row.paths?.join(', ') || '—' }}</span>
							<template v-else-if="key === 'rules'">
								<RouterLink v-for="rule in row.rules ?? []" :key="rule" :title="ruleLabel(rule)"
									:to="{name: 'Split Tunnel Rules', query: {rule}}" class="badge text-bg-primary me-1">{{ t("Covered") }}</RouterLink>
								<span v-if="!row.rules?.length">—</span>
							</template>
							<span v-else>{{ row[key]?.toLocaleString() ?? '—' }}</span>
						</td>
						<td v-if="view === 'client'"><button class="btn btn-sm btn-outline-primary" @click="emit('drill', row.key)">{{ t("Drill down") }}</button></td>
					</tr>
					<tr v-if="view !== 'flat' && expanded.has(id(row))">
						<td :colspan="props.columns.length + (view === 'client' ? 2 : 1)" class="bg-body-tertiary">
							<slot name="members" :group="ref(row)" :state="expanded.get(id(row))" />
						</td>
					</tr>
				</template>
			</tbody>
		</table>
	</div>
</template>
