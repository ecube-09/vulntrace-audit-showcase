import type {Snapshot} from "../shared";
import {useRecord} from "../shared";
import "./activity.css";

type Activity = {kind:string; ref:string; sid:number; at:string; title:string};
type Comparison = {id:number; base_id:number; target_id:number; created_at:string; files:number; changes:number; requirements:number};
type OverviewRecord = {comparisons:Comparison[]; counts:Record<string,number>; activity:Activity[];
  pending:{id:number;snapshot_id:number;rationale:string}[]; runs:{id:string;target_id:number}[]};
const kinds = ["snapshot","comparison","note","review","verification","evidence","scan","finding review","assessment","report"];
const name = (s?:Snapshot) => s?.path.split("/").filter(Boolean).pop() || "Repository";
const date = (s:string) => new Date(s).toLocaleString(undefined,{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"});
const snapshot = (records:Snapshot[], id:number) => records.find(s => s.id===id);
const impactLink = (id:number) => `/comparisons?impact=${id}`;

function eventLink(e:Activity) {
  switch(e.kind) {
    case "note":return `${impactLink(Number(e.ref))}#notes`;
    case "comparison":return impactLink(Number(e.ref));
    case "scan":return `/scans/${e.ref}`;
    case "finding review": {
      const [finding,sequence]=e.ref.split(":");
      return `/findings/${finding}?after_sequence=${Number(sequence)-1}#decision-${sequence}`;
    }
    case "report":return `/reports/${e.ref}`;
    case "review":return `/api/mappings/${e.ref}`;
    case "verification":return `/verification?sid=${e.sid}&run=${e.ref}`;
    case "evidence":return `/verification?sid=${e.sid}&evidence=${e.ref}`;
    case "assessment":return `/api/assessments/${e.ref}`;
    default:return `/repositories?sid=${e.sid}`;
  }
}

export function Pending({error,retry,label}:{error:string;retry:()=>void;label:string}) {
  return error ? <div className="empty" role="alert">Could not load {label}: {error} <button onClick={retry}>Retry</button></div>
    : <div className="skeleton" role="status">Loading {label}…</div>;
}

function Events({events,snapshots}:{events:Activity[];snapshots:Snapshot[]}) {
  return events.length ? <ol className="events">{events.map((e,i)=>
    <li key={`${e.kind}:${e.ref}:${i}`}><span className="event-mark" aria-hidden="true"></span>
      <div><a href={eventLink(e)}>{e.title}</a><small>{name(snapshot(snapshots,e.sid))} · snapshot {e.sid}</small></div>
      <time dateTime={e.at}>{date(e.at)}</time></li>)}</ol> :
    <p className="empty">No matching records.</p>;
}

function Revision({label,s}:{label:string;s:Snapshot}) {
  return <a className="revision" href={`/repositories?sid=${s.id}`}><span>{label}</span>
    <code>{s.git_commit.slice(0,10)}</code><small>Snapshot {s.id}</small></a>;
}

export function Overview({snapshots}:{snapshots:Snapshot[]}) {
  const record=useRecord<OverviewRecord>("/api/workspace/overview");
  const data=record.data;
  const latest=data?.comparisons[0];
  const base=latest && snapshot(snapshots,latest.base_id), target=latest && snapshot(snapshots,latest.target_id);
  return <><div className="page-head"><div><h1>Overview</h1><p>Repository changes, reviewed requirements and verification evidence.</p></div>
    <div className="actions"><a className="button" href="/intake">Import snapshot</a><a className="button primary" href="/comparisons?new=1">Create comparison <span>↗</span></a></div></div>
    {!data ? <Pending {...record} label="workspace records"/> : <>
    <section aria-label="Workspace counts" className="workspace-counts">{([
      ["Repositories",data.counts.repositories,"/repositories"],["Comparisons",data.counts.comparisons,"/history?kind=comparison"],
      ["Mappings awaiting review",data.counts.pending,"#review-queue"],["Runs needing attention",data.counts.attention_runs,"#review-queue"]
    ] as const).map(([label,value,href])=><a href={href} key={label}><strong>{value}</strong><span>{label}</span></a>)}</section>
    <div className="overview-columns"><div className="overview-primary">
      <section className="focus-comparison"><div className="focus-heading"><span className="glyph">⇄</span><h2>Latest comparison</h2>
        {latest && <code>#{latest.id}</code>}</div>
        {latest && base && target ? <><div className="focus-body"><h3>{name(target)}</h3>
          <div className="revision-pair"><Revision label="Baseline" s={base}/><span aria-hidden="true">→</span><Revision label="Target" s={target}/></div>
          <p><b>{latest.files}</b> changed files <span>·</span> <b>{latest.requirements}</b> potentially affected requirements</p></div>
          <div className="focus-foot"><time dateTime={latest.created_at}>{date(latest.created_at)}</time>
          <a href={impactLink(latest.id)}>Open comparison →</a></div></> :
          <div className="focus-body"><h3>No comparisons yet</h3><p>Choose two snapshots from one repository to see which requirements a change may affect.</p><a href="/comparisons">Choose revisions →</a></div>}
      </section>
      <section className="activity-section"><div className="section-head"><h2>Recent activity</h2><a href="/history">View history →</a></div><Events events={data.activity} snapshots={snapshots}/></section>
    </div><div className="overview-secondary">
      <section id="review-queue"><div className="section-head"><h2>Review queue</h2><span className="badge">{data.counts.pending+data.counts.attention_runs}</span></div>
        {!data.pending.length && !data.runs.length && <div className="queue-note"><strong>No open items</strong><p>No pending mappings or recorded runs needing attention.</p></div>}
        {data.pending.map(m=><a className="queue-row" href={`/inspect/${m.snapshot_id}#graph`} key={m.id}>Review mapping #{m.id}<small>{m.rationale}</small></a>)}
        {data.runs.map(r=><a className="queue-row" href={`/verification?sid=${r.target_id}&run=${r.id}`} key={r.id}>Inspect run <code>{r.id.slice(0,8)}</code></a>)}
      </section>
      <section><div className="section-head"><h2>Recent snapshots</h2><a href="/repositories">View all →</a></div>
        {snapshots.slice(0,4).map(s=><a className="snapshot-row" href={`/repositories?sid=${s.id}`} key={s.id}><strong>{name(s)}</strong><code>{s.git_commit.slice(0,8)}</code><small>{s.files} indexed {s.files===1 ? 'file' : 'files'} · snapshot {s.id}</small></a>)}
        {!snapshots.length && <p className="empty">Import a ZIP or index a local Git commit to begin.</p>}
      </section></div></div></>}
  </>;
}

export function History({snapshots}:{snapshots:Snapshot[]}) {
  const query=new URLSearchParams(location.search);
  const kind=query.get("kind")||"", page=Math.max(1,Number(query.get("page"))||1);
  const rec=useRecord<Activity[]>(`/api/workspace/history?${new URLSearchParams({kind,page:String(page)})}`);
  return <><div className="page-head"><div><h1>Investigation history</h1><p>Reopen the original revision, review or publication.</p></div><a className="button" href="/reports">Published reports →</a></div>
    <section className="panel"><div className="section-head"><h2>Recorded activity</h2><label>Record type <select value={kind} onChange={e=>location.assign(`/history?kind=${e.target.value}`)}><option value="">All records</option>{kinds.map(k=><option key={k}>{k}</option>)}</select></label></div>
    {rec.data ? <Events events={rec.data} snapshots={snapshots}/> : <Pending {...rec} label="investigation history"/>}
    <div className="actions">{page>1 && <a href={`/history?kind=${encodeURIComponent(kind)}&page=${page-1}`}>Previous</a>}{rec.data?.length===40 && <a href={`/history?kind=${encodeURIComponent(kind)}&page=${page+1}`}>Next</a>}</div></section></>;
}

type Hit={kind:string;label:string;sid:number;ref:number};
function resultLink(h:Hit) {
  switch(h.kind){
    case "repository":return `/repositories?repo=${h.ref}`;
    case "snapshot":return `/repositories?sid=${h.sid}`;
    case "file":return `/repositories?sid=${h.sid}&file=${encodeURIComponent(h.label)}`;
    case "requirement":return `/requirements?sid=${h.sid}&requirement=${h.ref}`;
    case "comparison":return impactLink(h.ref);
    case "report":return `/reports/${h.ref}`;
    default:return `/repositories?sid=${h.sid}&component=${h.ref}`;
  }
}
export function Search() {
  const query=new URLSearchParams(location.search).get("q")?.trim()||"";
  const result=useRecord<Hit[]>(query ? `/api/workspace/search?q=${encodeURIComponent(query)}` : null);
  return <><div className="page-head"><div><h1>Workspace search</h1><p>Find revisions, files, symbols, requirements and saved investigations.</p></div></div>
    <section className="panel"><h2>{query ? `Matches for “${query}”` : "Search records"}</h2>
    {!query ? <p className="empty">Enter a name, path or commit in the workspace search field.</p> : !result.data ? <Pending {...result} label="search results"/> :
    result.data.length ? <>{result.data.map((h,i)=><a className="search-result" key={i} href={resultLink(h)}><span className="badge">{h.kind}</span><span>{h.label}</span><small>Snapshot {h.sid} →</small></a>)}{result.data.length===80 && <p>Showing the first 80 matches. Refine the search for a narrower result.</p>}</> :
    <p className="empty">No records matched. Try a shorter symbol or path.</p>}</section></>;
}
