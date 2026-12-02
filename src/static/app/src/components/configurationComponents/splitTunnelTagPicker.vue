<script setup>
defineProps({tags: {type: Array, required: true}, inherit: Boolean});
const selection = defineModel({type: String, required: true});
const draft = defineModel("draft", {type: Object, required: true});
</script>

<template>
	<div class="row g-2">
		<label class="col-12">Tag
			<select v-model="selection" class="form-select mt-1">
				<option v-if="inherit" value="inherit">Same tag as the existing rule</option>
				<option value="">Untagged</option>
				<option v-if="selection && !['inherit', 'new'].includes(selection) && !tags.some(tag => tag.id === selection)" :value="selection" disabled>Tag no longer exists</option>
				<option v-for="tag in tags" :key="tag.id" :value="tag.id">{{ tag.name }}</option>
				<option value="new">Create a tag</option>
			</select>
		</label>
		<template v-if="selection === 'new'">
			<label class="col-md-4">Tag name
				<input v-model.trim="draft.name" class="form-control mt-1" required maxlength="32" pattern="[A-Za-z0-9_\-]{1,32}">
			</label>
			<label class="col-md-4">Tag color (optional)
				<input v-model.trim="draft.color" class="form-control mt-1" placeholder="#5865f2" maxlength="7" pattern="#[0-9A-Fa-f]{6}">
			</label>
			<label class="col-md-4">Tag note (optional)
				<input v-model="draft.note" class="form-control mt-1" maxlength="1024">
			</label>
		</template>
	</div>
</template>
