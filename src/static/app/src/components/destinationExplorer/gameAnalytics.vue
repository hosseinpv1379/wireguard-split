<script setup>
import {computed, nextTick, ref, watch} from "vue";
import {fetchPost} from "@/utilities/fetch.js";
const props = defineProps(["clients","split","sessionId"]);
const emit = defineEmits(["rule","clear"]);
const open=ref(false), state=ref(null), error=ref(""), rows=ref([]), series=ref([]), detail=ref(null);
const group=ref("endpoint"), metric=ref("traffic"), period=ref("24"), client=ref(""), game=ref(""), scope=ref("");
const start=ref(""), end=ref(""), trend=ref(false), limit=ref(20), selected=ref([]), target=ref("");
const editor=ref(null), preview=ref(null), approved=ref([]), baseline=ref(30);
const ip=ref(""), protocol=ref("udp"), port=ref(0), domain=ref("");
let revision=0;
const max=computed(()=>Math.max(1,...rows.value.map(r=>trend.value?r.growth:r.value)));
const seriesMax=computed(()=>Math.max(1,...series.value.map(r=>r.value)));
async function api(action,data={}) {
	let result;
	await fetchPost("/api/collectedDestinations/analytics/"+action,data,r=>result=r);
	if (!result?.status) throw Error(result?.message || "Analytics request failed.");
	return result.data;
}
async function run(fn) {
	error.value="";
	try {await fn();} catch(e){error.value=e.message;}
}
async function status(){state.value=await api("status");}
function filters(){
	const until=period.value==="custom"?Math.floor(Date.parse(end.value)/1000):Math.floor(Date.now()/60000)*60+60;
	const from=period.value==="custom"?Math.floor(Date.parse(start.value)/1000):until-Number(period.value)*3600;
	const data={from,until,metric:metric.value,group:group.value,limit:limit.value,trending:trend.value};
	if(client.value)data.client=JSON.parse(client.value);
	if(game.value)data.game=game.value;
	if(scope.value){const [kind,id]=scope.value.split(":");data[kind]=id;}
	return data;
}
async function load(){
	const token=++revision;
	rows.value=[];selected.value=[];series.value=[];preview.value=null;detail.value=null;
	const result=await api("rank",filters());
	if(token===revision) rows.value=result;
}
watch([group,metric,period,client,game,scope,trend,limit,start,end],()=>{if(open.value && (period.value!=="custom" || start.value && end.value))run(load);});
watch(()=>JSON.stringify(props.clients.map(c=>[c.ingress,c.peer])),()=>{if(open.value)run(load);});
watch(()=>props.sessionId,()=>{preview.value=null;});
async function toggle(e){open.value=e.target.open;if(open.value)await run(async()=>{await status();await load();});}
const chartLabel=ref("");
let chartRequest=0;
async function inspect(row) {
    const forGame=group.value==="game";
    if (forGame) {
        game.value=row.key[0];
        group.value="endpoint";
        await nextTick();
    } else {
        [ip.value,protocol.value,port.value]=row.key;
        domain.value="";
    }
    const token=++chartRequest;
    const version=revision;
    const args={...filters(),group:"hour",metric:"traffic",trending:false};
    if (!forGame) args.endpoint=row.key;
    const values=await api("rank",args);
    if(token!==chartRequest || version!==revision) return;
    const amounts=new Map(values.map(p=>[p.key[0],p.value]));
    const points=[];
    for(let hour=Math.floor(args.from/3600)*3600;hour<args.until;hour+=3600) {
        points.push({key:[hour],value:amounts.get(hour) ?? 0});
    }
    chartLabel.value=row.key.join(" · ");
    series.value=points;
    if(!forGame && state.value.settings.identify && (!client.value || state.value.settings.clientGames)) {
        detail.value=row.classification || {confidence:"Pending"};
    }
}
async function deleteGame(name){
    if(!window.confirm("Delete "+name+"?"))return;
    await api("delete",{name});
    await status();
    await load();
}
async function importGames(event){
    const file=event.target.files[0];
    if(!file)return;
    await api("import",{games:JSON.parse(await file.text())});
    await status();
    await load();
}
async function debug(){detail.value=await api("debug",{ip:ip.value,protocol:protocol.value,port:port.value,domain:domain.value});}
const editingName=ref("");
function edit(g){editingName.value=g?.name || "";editor.value=g?JSON.parse(JSON.stringify(g)):{name:"",category:"game",enabled:true,evidence:[]};}
const weights={domain:60,cidr:35,port:10,asn:15};
async function save(){await api("save",editor.value);await status();editor.value=null;await load();}
async function download(){
	const url=URL.createObjectURL(new Blob([JSON.stringify(state.value.games,null,2)],{type:"application/json"}));
	const link=document.createElement("a");link.href=url;link.download="game-signatures.json";link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function review(session){
	const data=session?{session:props.sessionId,baseline:baseline.value}:{game:target.value,addresses:selected.value.map(k=>k[0])};
	const result=await api(session?"learn":"assignPreview",data);
	preview.value={...result,data,session};approved.value=[];
}
async function approve(){
	const p=preview.value;
	await api(p.session?"approve":"assign",{...p.data,selected:approved.value,confirm:true,token:p.token});
	preview.value=null;await status();await load();
}
async function clear(){
	if(!confirm("Delete collected destinations, sessions, DNS observations, rollups and classifications?"))return;
	await api("clear",{confirm:true});emit("clear");await load();
}
</script>
<template>
<details class="card card-body mb-3" @toggle="toggle">
<summary>Destination and game analytics</summary>
<p v-if="error" role="alert" class="text-danger">{{error}}</p>
<div v-if="state && open">
<div class="d-flex flex-wrap gap-2 my-3">
<label>Period <select v-model="period"><option v-for="h in [1,24,168,720]" :value="String(h)">{{h}} hours</option><option value="custom">Custom</option></select></label>
<template v-if="period==='custom'"><label>From <input type="datetime-local" v-model="start"></label><label>Until <input type="datetime-local" v-model="end"></label></template>
<label>Group <select v-model="group"><option v-for="g in ['endpoint','domain','subnet','port',...(state.settings.identify?['game']:[])]">{{g}}</option></select></label>
<label>Rank by <select v-model="metric"><option v-for="m in ['traffic','connections','clients','minutes']">{{m}}</option></select></label>
<label>Top <input type="number" min="1" max="100" v-model.number.lazy="limit" style="width:5em"></label>
<label>Client <select v-model="client"><option value="">All</option><option v-for="c in clients" :value="JSON.stringify([c.ingress,c.peer])">{{c.name}}</option></select></label>
<label>Coverage <select v-model="scope"><option value="">All</option><option v-for="t in split.tags" :value="'tag:'+t.id">{{t.name}}</option><option v-for="r in split.rules" :value="'rule:'+r.id">{{r.note || r.destination || r.id}}</option></select></label>
<label v-if="state.settings.identify">Game <select v-model="game"><option value="">All</option><option>Unclassified</option><option>Ambiguous</option><option>Pending</option><option v-for="g in state.games">{{g.name}}</option></select></label>
<label><input type="checkbox" v-model="trend"> Growth since previous period</label>
<button @click="run(load)">Refresh</button></div>
<p v-if="metric==='minutes'">Estimated activity counts each minute with a traffic observation once per client in each group.</p>
<p v-if="!rows.length">No observations in this selection.</p>
<table v-else class="table table-sm"><thead><tr><th>{{group}}</th><th v-if="group==='endpoint' && state.settings.identify && (!client || state.settings.clientGames)">Classification</th><th>{{metric}} {{ metric==='traffic'?'(bytes)':'' }}</th><th v-if="trend">Growth</th></tr></thead><tbody>
<tr v-for="r in rows" :key="JSON.stringify(r.key)"><td><input v-if="group==='endpoint'" type="checkbox" :value="r.key" v-model="selected">
<button v-if="['endpoint','game'].includes(group)" class="btn btn-link btn-sm" @click="run(()=>inspect(r))">{{r.key.join(' · ')}}</button><span v-else>{{r.key.join(' · ')}}</span></td>
<td v-if="group==='endpoint' && state.settings.identify && (!client || state.settings.clientGames)">{{r.classification?.game}} · {{r.classification?.confidence || "Pending"}} {{r.classification?.score}}</td><td><meter :max="max" :value="trend?r.growth:r.value"/> {{r.value.toLocaleString()}}</td><td v-if="trend">{{r.growth.toLocaleString()}}</td></tr></tbody></table>
<figure v-if="series.length"><figcaption>Hourly traffic · {{chartLabel}} (bytes)</figcaption>
<div style="overflow:auto;white-space:nowrap"><span v-for="p in series" :title="new Date(p.key[0]*1000).toLocaleString()+' · '+p.value+' bytes'" :style="{display:'inline-block',background:'var(--bs-primary)',width:'10px',marginRight:'2px',height:(60*p.value/seriesMax)+'px'}"></span></div><small>{{new Date(series[0].key[0]*1000).toLocaleString()}} – {{new Date((series[series.length-1].key[0]+3600)*1000).toLocaleString()}}</small></figure>
<div v-if="game && !['Unclassified','Pending','Ambiguous'].includes(game) && group==='endpoint'">
<button v-for="mode in ['Create new rule','Add to tag']" :disabled="!selected.length" @click="emit('rule',mode,selected.map(key=>({view:'flat',key})),undefined,filters())">{{mode}} from selected destinations</button></div>
<div v-if="game==='Unclassified' && group==='endpoint'"><label>Assign to <select v-model="target"><option v-for="g in state.games">{{g.name}}</option></select></label>
<button :disabled="!target || !selected.length" @click="run(()=>review(false))">Preview bulk assignment</button></div>
<div v-if="sessionId && state.settings.identify"><label>Baseline before capture (minutes) <input type="number" min="1" max="1440" v-model.number="baseline"></label>
<button @click="run(()=>review(true))">Learn signatures from this session</button></div>
<section v-if="preview"><h4>Review evidence for {{preview.game}}</h4><p>Shared ports and CDN networks can identify unrelated traffic. Review collisions before approval.</p>
<label v-for="i in preview.items" class="d-block"><input type="checkbox" v-model="approved" :value="[i.type,i.value]"> {{i.type}} {{i.value}} · {{i.count ?? '—'}} connections · {{i.observedDestinations}} observed destinations · {{i.observedClients}} observed clients · other games {{i.otherGames.join(', ') || 'none'}}</label>
<button :disabled="!approved.length" @click="run(approve)">Approve selected evidence</button></section>
<details><summary>Classification debug</summary><label>IP <input v-model="ip"></label><label>Protocol <select v-model="protocol"><option>udp</option><option>tcp</option><option>icmp</option></select></label><label>Port <input type="number" v-model.number="port"></label><label>Domain <input v-model="domain"></label><button @click="run(debug)">Score destination</button></details>
<pre v-if="detail">{{JSON.stringify(detail,null,2)}}</pre>
<details><summary>Game signatures</summary>
<div v-for="g in state.games">{{g.name}} · {{g.enabled?'enabled':'disabled'}} <button @click="edit(g)">Edit evidence</button>
<button @click="run(()=>deleteGame(g.name))">Delete</button></div>
<button @click="edit()">Add signature</button><button @click="download">Export JSON</button>
<label>Import JSON <input type="file" accept=".json" @change="e=>run(()=>importGames(e))"></label>
<form v-if="editor" @submit.prevent="run(save)">
<label>Name <input required maxlength="120" v-model="editor.name" :readonly="!!editingName"></label>
<label>Category <select v-model="editor.category"><option v-for="c in ['game','launcher','anticheat','voice','other']">{{c}}</option></select></label>
<label><input type="checkbox" v-model="editor.enabled"> Enabled</label>
<div v-for="(item,index) in editor.evidence" :key="index">
<label>Type <select v-model="item.type" @change="item.weight=weights[item.type]"><option v-for="(_,k) in weights">{{k}}</option></select></label>
<label>Value <input required v-model="item.value" :placeholder="{domain:'*.example.com',port:'udp/1234-1240',cidr:'Public IP or CIDR',asn:'AS number'}[item.type]"></label>
<label>Weight <input type="number" min="1" :max="weights[item.type]" v-model.number="item.weight"></label>
<small>{{item.source}} {{item.added_by}} {{item.session}}</small>
<button type="button" @click="editor.evidence.splice(index,1)">Remove evidence</button></div>
<button type="button" @click="editor.evidence.push({type:'domain',value:'',weight:60})">Add evidence</button>
<button>Save signature</button><button type="button" @click="editor=null">Cancel</button></form></details>
<details><summary>Privacy and retention</summary>
<p>Analytics stores destination activity by client. Identification infers game use from shared network evidence. Manage per-client opt-out in Collector settings.</p>
<label><input type="checkbox" v-model="state.settings.identify"> Enable game identification</label>
<label><input type="checkbox" v-model="state.settings.clientGames"> Allow per-client game views</label>
<label>Rollup days <input type="number" min="1" max="365" v-model.number="state.settings.rollupDays"></label>
<label>Classification days <input type="number" min="1" max="365" v-model.number="state.settings.resultDays"></label>
<button @click="run(async()=>{await api('settings',state.settings);game='';group='endpoint';await status();await load();})">Save settings</button>
<button class="btn btn-outline-danger" @click="run(clear)">Delete all analytics data</button></details>
</div></details>
</template>

<style scoped>
summary { cursor: pointer; font-weight: 600; }
details details { margin: .8rem 0; border-top: 1px solid var(--bs-border-color); padding-top: .65rem; }
label { margin: .3rem .6rem .3rem 0; }
input, select, button { color: var(--bs-body-color); }
input:not([type="checkbox"]), select, button:not(.btn) {
	background: var(--bs-body-bg); border: 1px solid var(--bs-border-color);
	border-radius: .35rem; padding: .25rem .45rem;
}
button { margin: .15rem; }
button:disabled { opacity: .5; }
meter { width: clamp(4rem, 12vw, 12rem); }
pre { max-height: 22rem; overflow: auto; padding: .75rem; background: var(--bs-tertiary-bg); }
</style>
