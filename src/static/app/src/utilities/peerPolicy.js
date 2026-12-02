const units = {MB: 1024 ** 2, GB: 1024 ** 3, TB: 1024 ** 4};

export function localDateTime(date) {
	const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
	return local.toISOString().slice(0, 16);
}

export function policyDraft(policy) {
	const bytes = policy?.quota_bytes;
	const unit = bytes >= units.TB ? "TB" : bytes >= units.GB || !bytes ? "GB" : "MB";
	return {amount: bytes ? String(bytes / units[unit]) : "", unit,
		expiry: policy?.expires_at ? localDateTime(new Date(policy.expires_at * 1000)) : ""};
}

export function policyPayload(draft, {quota = true, expiry = true} = {}) {
	const result = {};
	if (quota) {
		const amount = Number(draft.amount);
		const bytes = Math.round(amount * units[draft.unit]);
		if (draft.invalidAmount || !Number.isSafeInteger(bytes) || amount < 0 || (amount > 0 && bytes === 0)) {
			throw new Error("Enter a valid traffic limit.");
		}
		result.quota_bytes = bytes || null;
	}
	if (expiry) {
		const seconds = draft.expiry ? Math.floor(new Date(draft.expiry).getTime() / 1000) : null;
		if (seconds !== null && (!Number.isSafeInteger(seconds) || seconds <= 0 || seconds > 253402300799)) {
			throw new Error("Enter a valid expiry date.");
		}
		result.expires_at = seconds;
	}
	return result;
}

export function formatPolicyBytes(bytes) {
	const unit = bytes >= units.TB ? "TB" : bytes >= units.GB ? "GB" : "MB";
	return `${(bytes / units[unit]).toLocaleString(undefined, {maximumFractionDigits: 2})} ${unit}`;
}
