import {computed} from "vue";
import {DashboardConfigurationStore} from "@/stores/DashboardConfigurationStore.js";

export function useExplorerText() {
	const store = DashboardConfigurationStore();
	const t = key => store.Locale?.[key] || key;
	const rtl = computed(() => store.Configuration?.Server?.dashboard_language === "fa-IR"
		|| store.Locale?.["Gaming Guide"] === "راهنمای بازی");
	const locale = computed(() => rtl.value ? "fa-IR" : "en");
	function localTime(value) {
		return value ? new Date(value * 1000).toLocaleString(locale.value) : "—";
	}
	function relative(value) {
		if (!value) return "—";
		const seconds = value - Date.now() / 1000;
		const [unit, scale] = [[ "day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]]
			.find(([, count]) => Math.abs(seconds) >= count) ?? ["second", 1];
		return new Intl.RelativeTimeFormat(locale.value, {numeric: "auto"}).format(Math.round(seconds / scale), unit);
	}
	function size(bytes = 0) {
		const index = bytes ? Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), 4) : 0;
		return new Intl.NumberFormat(locale.value, {maximumFractionDigits: 1})
			.format(bytes / 1024 ** index) + " " + ["B", "KB", "MB", "GB", "TB"][index];
	}
	return {t, rtl, localTime, relative, size};
}

export const views = {flat: "Flat", domain: "By domain", port: "By port", subnet: "By subnet", client: "By client"};
export const columns = {label: "Destination or group", domains: "Domains", traffic: "Traffic", connections: "Connections",
	clients: "Clients", ip_count: "IPs", first_seen: "First seen", last_seen: "Last seen", paths: "Observed path", rules: "Coverage"};
export const refKey = ref => JSON.stringify([ref.view, ref.key]);
export const clientKey = client => JSON.stringify([client.ingress, client.peer]);
