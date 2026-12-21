import { useEffect, useMemo, useRef, useState } from 'react'
import { type Snapshot, request, useRecord } from '../shared'
import {type Change, type Revision, graph, initialSelection, revisionKey, selectedRevisions, witnesses} from './selection'
import './comparison.css'
import {FileDiff,InvestigationNotes} from './RecordTools'
import VerifyAction from '../assurance/VerifyAction'
import ArchitectureChanges from '../graph/ArchitectureChanges'
import CommitDetails from '../repositories/CommitDetails'

type Saved = { id: number; base_id: number; target_id: number; digest: string; created_at: string; report: {
  base_commit: string; target_commit: string; algorithm: string; changes: Change[]; affected: Revision[];
  changed_files: string[]; file_moves?:{base:string;target:string;basis:string}[]; changed_runtime_inputs: string[]; runtime_inputs_unknown: boolean;
  diagnostics: Record<'base' | 'target', Record<string, string[]>>
} }
type Observation = { id: number; invariant_id: number; version: number; test_id: number; outcome: string; executed_at: string; run_id: string }
type Pair = Pick<Saved, 'id' | 'base_id' | 'target_id'>
type History = { impact: Pair[]; assessments: Pair[]; evidence: Observation[]; scans: {id:number}[] }
type Assessment = {id:number;report:{environment_digest:string;invariants:{invariant_id:number;version:number;state:string;checks:{state:string;reasons?:string[];evidence_id?:number;snapshot_id?:number}[]}[]}}
const sides = ['base', 'target'] as const
const label = { base: 'Baseline', target: 'Target' }
const url = (base: number, target: number, impact: number) => `/comparisons?sid=${target}&base=${base}&impact=${impact}`

function Excerpt({sid, path, line}: {sid: number; path: string; line: number}) {
  const query = new URLSearchParams({path, line: String(line)})
  const result = useRecord<{start_line: number; lines: string[]; sha256: string}>(`/api/snapshots/${sid}/source?${query}`)
  if (result.error) return <p role="alert">{result.error} <button onClick={result.retry}>Retry excerpt</button></p>
  if (!result.data) return <p>Loading source excerpt…</p>
  const {start_line, lines, sha256} = result.data
  return <><pre>{lines.map((text,i) => `${start_line+i}  ${text}`).join('\n')}</pre>
    <a href={`/inspect/${sid}/source?${query}`}>Cite source at line {line}</a>
    <details><summary>File digest</summary><code>{sha256}</code></details></>
}

function SideDetail({side, change, saved}: {side: typeof sides[number]; change: Change; saved: Saved}) {
  const sid = side === 'base' ? saved.base_id : saved.target_id
  const records = change[side]
  const components = useRecord<{component_id: number; line_start: number; line_end: number}[]>(records.length ? `/api/snapshots/${sid}/components` : null)
  return <section><h3>{label[side]} <span className="badge">#{sid}</span></h3>
    {change.base_path && <p><code>{side==='base'?change.base_path:change.path} · {side==='base'?change.base_name:change.qualified_name}</code></p>}
    {!records.length && <p>No matched component on this side.</p>}
    {components.error && <p role="alert">{components.error} <button onClick={components.retry}>Retry source</button></p>}
    {records.map(record => {
      const location = components.data?.find(c => c.component_id === record.component_id)
      return <div key={record.component_id}><a href={graph(sid, saved.id, record.component_id)}>Trace component #{record.component_id}</a>
        {location && <Excerpt sid={sid} path={(side==='base' && change.base_path)||change.path} line={location.line_start}/>}
        {record.invariants.length === 0 && <p className="muted">No confirmed invariant path recorded.</p>}
        {record.invariants.map(w => <div key={`${w.invariant_id}:${w.version}`}><strong>{w.key} v{w.version}</strong>
          <ol>{w.mapping_path.map(h => <li key={h.mapping_id}>Mapping #{h.mapping_id}, review {h.review_sequence}</li>)}</ol></div>)}
      </div>
    })}
  </section>
}

function Drawer({change, saved, close}: {change: Change; saved: Saved; close: () => void}) {
  const ref = useRef<HTMLDialogElement>(null)
  const [overlay, setOverlay] = useState(() => !window.matchMedia('(min-width: 1200px)').matches)
  useEffect(() => {
    const query = window.matchMedia('(min-width: 1200px)')
    const update = () => setOverlay(!query.matches)
    query.addEventListener('change', update)
    return () => query.removeEventListener('change', update)
  }, [])
  useEffect(() => {
    const dialog = ref.current
    if (overlay) dialog?.showModal()
    return () => dialog?.close()
  }, [overlay])
  const content = <>
    <div className="comparison-inspector-head"><strong>Component inspector</strong><button aria-label="Close inspector" onClick={close}>Close</button></div>
    <h2 id="comparison-detail">{change.qualified_name}</h2><code>{change.path}</code><p>{change.kind} / {change.change}</p>
    {change.match_basis && <p>Match basis: {change.match_basis}{change.definition_edited && ' · definition also edited'}</p>}
    {sides.map(side => <SideDetail key={side} side={side} change={change} saved={saved}/>)}
  </>
  return overlay ? <dialog ref={ref} className="comparison-drawer" aria-labelledby="comparison-detail" onCancel={close}>{content}</dialog>
    : <aside className="panel comparison-inspector" aria-labelledby="comparison-detail">{content}</aside>
}

function Pager({page, count, size, change}: {page:number; count:number; size:number; change:(n:number)=>void}) {
  if (count <= size) return null
  return <div className="comparison-pager"><button disabled={!page} onClick={() => change(page-1)}>Previous</button>
    <span>{page+1} / {Math.ceil(count/size)}</span><button disabled={(page+1)*size >= count} onClick={() => change(page+1)}>Next</button></div>
}

function FileTree({saved, selected, select, showFile}: {saved:Saved; selected:Change|null; select:(c:Change|null)=>void;showFile:(path:string)=>void}) {
  const [filter, setFilter] = useState('')
  const [expanded, setExpanded] = useState(selected?.path ?? '')
  const files = useMemo(() => {
    const byPath = new Map<string,Change[]>()
    const q = filter.trim().toLowerCase()
    const moved = new Map(saved.report.file_moves?.map(m=>[m.base,m.target]))
    for (const path of saved.report.changed_files) if (path.toLowerCase().includes(q)) byPath.set(moved.get(path)??path,[])
    for (const c of saved.report.changes) {
      if (!`${c.path} ${c.base_path??''} ${c.qualified_name} ${c.base_name??''} ${c.change}`.toLowerCase().includes(q)) continue
      const path = moved.get(c.path)??c.path
      if (!byPath.has(path)) byPath.set(path,[])
      byPath.get(path)!.push(c)
    }
    return [...byPath]
  }, [filter,saved])
  const [page, setPage] = useState(() => Math.floor(Math.max(0,files.findIndex(([path]) => path === selected?.path))/12))
  const [symbolPage, setSymbolPage] = useState(() => Math.floor(Math.max(0,files.find(([path]) => path === selected?.path)?.[1].findIndex(c => c === selected) ?? 0)/12))
  return <section className="panel comparison-tree"><h2>Changed files <small>{saved.report.changed_files.length}</small></h2>
    <label htmlFor="change-filter">Filter files and symbols</label>
    <input id="change-filter" type="search" value={filter} onChange={e => {setFilter(e.target.value);setPage(0);setSymbolPage(0)}}/>
    <button onClick={() => select(null)} aria-pressed={!selected}>All affected requirements</button>
    {files.slice(page*12,page*12+12).map(([path, changes]) => <div key={path}>
      <button className="comparison-file" aria-expanded={expanded===path} onClick={() => {setExpanded(expanded===path ? '' : path);setSymbolPage(0);showFile(path)}}>
        <span aria-hidden="true">{expanded===path ? '▾' : '▸'}</span><span>{path}{saved.report.file_moves?.find(m=>m.target===path) && <small>Moved from {saved.report.file_moves.find(m=>m.target===path)?.base}</small>}</span><small>{changes.length}</small></button>
      {expanded===path && <div className="comparison-symbols">{changes.slice(symbolPage*12,symbolPage*12+12).map(c => <button key={`${c.kind}:${c.qualified_name}`} aria-pressed={selected===c} onClick={() => select(c)}>
        <strong>{c.qualified_name}</strong><small>{c.change} / {c.kind}</small></button>)}
        {!changes.length && <small>No changed symbols.</small>}<Pager page={symbolPage} count={changes.length} size={12} change={setSymbolPage}/></div>}
    </div>)}
    {!files.length && <p>No matching files.</p>}<Pager page={page} count={files.length} size={12} change={setPage}/>
  </section>
}

type LoadedHistory = ReturnType<typeof useRecord<History>>
function useAssessment(history: LoadedHistory, base:number, target:number) {
  const id = history.data?.assessments.filter(a => a.base_id===base && a.target_id===target).at(-1)?.id
  return useRecord<Assessment>(id ? `/api/assessments/${id}` : null)
}
function EvidenceCell({sid,history,revision,assessment}: {sid:number;history:LoadedHistory;revision:Revision;assessment:ReturnType<typeof useAssessment>}) {
  if (history.error) return <td><button onClick={history.retry}>Retry evidence</button><small>{history.error}</small></td>
  if (!history.data || assessment.loading) return <td>Loading…</td>
  const records = history.data.evidence.filter(e => revisionKey(e)===revisionKey(revision))
  const result = assessment.data?.report.invariants.find(r => revisionKey(r)===revisionKey(revision))
  return <td>{assessment.error && <button onClick={assessment.retry}>Retry assessment</button>}
    {result && assessment.data ? <><strong>{result.state}</strong><small><a href={`/api/assessments/${assessment.data.id}`}>Assessment #{assessment.data.id}</a></small>
      {result.checks.map((check,i) => <div key={i}>{check.evidence_id && check.snapshot_id && <a href={`/verification?sid=${check.snapshot_id}&evidence=${check.evidence_id}`}>Evidence #{check.evidence_id}</a>}
          {check.evidence_id && check.snapshot_id && <small>{check.snapshot_id===sid?'Recorded on this snapshot':'Baseline evidence'} · snapshot #{check.snapshot_id}</small>}
          {!!check.reasons?.length && <small>{check.reasons.join('; ')}</small>}</div>)}</> : <small>Not assessed</small>}
    <small>Observations on #{sid}</small>
    {records.length ? records.map(e => <div key={e.id}><a href={`/verification?sid=${sid}&evidence=${e.id}`}>{e.outcome} · #{e.id}</a><small>Test #{e.test_id}</small></div>) : <span className="muted">No observation</span>}</td>
}

type Scan = {id:number; report:{scanner:string; version:string; scanned_files:number; findings:{rule:string;path:string;line:number;message:string;citation:string}[]}}
function StaticScan({history,sid}: {history:LoadedHistory;sid:number}) {
  const id = history.data?.scans.at(-1)?.id
  const scan = useRecord<Scan>(id ? `/api/scans/${id}` : null)
  const [page,setPage] = useState(0)
  const data = scan.data?.report
  return <section className="panel"><h2>Target static scan</h2>
    {history.error || scan.error ? <p role="alert">{history.error || scan.error} <button onClick={history.error ? history.retry : scan.retry}>Retry scan</button></p>
      : history.loading || scan.loading ? <p>Loading scan…</p> : !data ? <p>No saved scan on snapshot #{sid}.</p>
      : <><p><a href={`/scans/${id}`}>Scan #{id}</a> / {data.scanner} {data.version} / {data.scanned_files} files / {data.findings.length} findings</p>
        {data.findings.slice(page*6,page*6+6).map((f,i) => <p key={page*6+i}><strong>{f.rule}</strong> {f.message} <a href={f.citation}>{f.path}:{f.line}</a></p>)}
        <Pager page={page} size={6} count={data.findings.length} change={setPage}/></>}
  </section>
}

function Results({saved, targetHistory}: {saved: Saved; targetHistory: LoadedHistory}) {
  const report = saved.report
  const [selected, select] = useState<Change | null>(() => initialSelection(report.changes))
  const [file,showFile] = useState(selected?.path ?? report.changed_files[0] ?? '')
  const [inspect, setInspect] = useState(() => window.matchMedia('(min-width: 1200px)').matches)
  const [page,setPage] = useState(0)
  const baseline = useRecord<History>(`/api/snapshots/${saved.base_id}/history`)
  const baseAssessment = useAssessment(baseline,saved.base_id,saved.base_id)
  const targetAssessment = useAssessment(targetHistory,saved.base_id,saved.target_id)
  const revisions = selectedRevisions(report.affected, selected)
  const names = useMemo(() => new Map(report.changes.flatMap(c => witnesses(c).map(w => [revisionKey(w),w.key] as const))), [report])
  return <>
    <p className="muted">{report.changed_files.length} changed files · {report.changes.length} changed symbols · {report.affected.length} potentially affected requirement revisions</p>
    <div className={`comparison-investigation ${inspect && selected ? 'with-inspector' : ''}`}>
      <FileTree saved={saved} selected={selected} showFile={showFile} select={c => {select(c);if(c) showFile(c.path);setPage(0);setInspect(Boolean(c))}}/>
      <section className="panel comparison-impact"><h2>Requirement impact</h2>
        <p><strong>{selected?.qualified_name ?? 'All affected requirements'}</strong><small>{selected?.path ?? `${report.changes.length} changed symbols`}</small></p>
        {selected && <button aria-expanded={inspect} onClick={() => setInspect(!inspect)}>{inspect ? 'Hide inspector' : 'Inspect component'}</button>}
        <div className="table-scroll"><table><thead><tr><th>Requirement</th><th>Baseline<small>#{saved.base_id}</small></th><th>Target<small>#{saved.target_id}</small></th></tr></thead>
          <tbody>{revisions.slice(page*12,page*12+12).map(r => <tr key={revisionKey(r)}><th scope="row">{names.get(revisionKey(r)) ?? `Invariant #${r.invariant_id}`}<small>Revision {r.version}</small>
            <details><summary>Test links</summary>{sides.map(side => <p key={side}>{label[side]}: {r[`${side}_tests`].map(cid => <a className="comparison-id" key={cid} href={graph(saved[`${side}_id`],saved.id,cid)}>#{cid}</a>)}{!r[`${side}_tests`].length && 'None confirmed'}</p>)}
              <p>Target candidates: {r.target_test_candidates.map(cid => <a className="comparison-id" key={cid} href={graph(saved.target_id,saved.id,cid)}>#{cid}</a>)}{!r.target_test_candidates.length && 'None'}</p></details></th>
              <EvidenceCell sid={saved.base_id} history={baseline} revision={r} assessment={baseAssessment}/><EvidenceCell sid={saved.target_id} history={targetHistory} revision={r} assessment={targetAssessment}/></tr>)}</tbody></table></div>
        {!revisions.length && <div className="empty"><p>{selected ? 'No confirmed requirement path for this symbol.' : 'No affected requirements recorded.'}</p>
          <a href={`/requirements?sid=${saved.target_id}`}>Review requirements on the target →</a></div>}
        <Pager page={page} size={12} count={revisions.length} change={setPage}/>
      </section>
      {inspect && selected && <Drawer change={selected} saved={saved} close={() => setInspect(false)}/>}
    </div>
    <p className="muted">Impact paths use the reviews saved with comparison #{saved.id}. The evidence columns show observations recorded on each snapshot, including later runs. For a frozen assessment, open a <a href="/reports">published report</a>.</p>
    <StaticScan history={targetHistory} sid={saved.target_id}/>
    <VerifyAction sid={saved.target_id} base={saved.base_id} impactId={saved.id} onComplete={targetHistory.retry}/>
    <FileDiff id={saved.id} files={report.changed_files} moves={report.file_moves} file={file} select={showFile}/>
    <ArchitectureChanges id={saved.id}/>
    <InvestigationNotes id={saved.id}/>
    <section className="panel"><h2>Impact report #{saved.id}</h2>
      <details><summary>Report provenance</summary>
        <dl>{sides.map(side => <div key={side}><dt>{label[side]} commit</dt><dd><code>{report[`${side}_commit`]}</code></dd></div>)}
          <dt>Comparison algorithm</dt><dd>{report.algorithm}</dd><dt>Report digest</dt><dd><code>{saved.digest}</code></dd>
          <dt>Created</dt><dd>{saved.created_at}</dd></dl><a href={`/api/impact/${saved.id}`}>Open immutable report JSON</a>
          <CommitDetails sid={saved.base_id} label="Baseline commit metadata"/><CommitDetails sid={saved.target_id} label="Target commit metadata"/>
      </details>
    </section>
    <section className="panel"><h2>Files and coverage</h2>
      <details open={report.runtime_inputs_unknown}><summary>Runtime inputs ({report.changed_runtime_inputs.length})</summary>
        {report.runtime_inputs_unknown && <p>Runtime inputs could not be fully compared.</p>}<ul>{report.changed_runtime_inputs.map(p => <li key={p}>{p}</li>)}</ul></details>
      {sides.map(side => <details key={side}><summary>{label[side]} diagnostics ({Object.keys(report.diagnostics[side]).length} files)</summary>
        {Object.entries(report.diagnostics[side]).map(([p, messages]) => <p key={p}><code>{p}</code>: {messages.join('; ')}</p>)}</details>)}
    </section>
  </>
}

function Workspace({snapshots, saved}: {snapshots: Snapshot[]; saved: Saved | null}) {
  const query = new URLSearchParams(window.location.search)
  const [targetId, setTarget] = useState(saved?.target_id ?? (Number(query.get('sid')) || snapshots[0]?.id || 0))
  const target = snapshots.find(s => s.id === targetId)
  const compatible = snapshots.filter(s => s.id !== targetId && s.repository_id === target?.repository_id && s.index_version === target.index_version)
  const [baseChoice, setBase] = useState(saved?.base_id ?? (Number(query.get('base')) || compatible[0]?.id || 0))
  const base = compatible.find(s => s.id === baseChoice)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const history = useRecord<History>(target ? `/api/snapshots/${targetId}/history` : null)
  const showSaved = saved && saved.base_id === baseChoice && saved.target_id === targetId
  async function compare() {
    if (!base || !target || busy) return
    setBusy(true)
    setError('')
    try {
      const result = await request<Saved>(`/api/snapshots/${base.id}/impact/${target.id}`, {method: 'POST'})
      window.location.assign(url(result.base_id,result.target_id,result.id))
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }
  function chooseTarget(id: number) {
    const next = snapshots.find(s => s.id === id)
    const alternatives = snapshots.filter(s => s.id !== id && s.repository_id === next?.repository_id && s.index_version === next.index_version)
    setTarget(id)
    setBase(alternatives.find(s => s.id === baseChoice)?.id ?? alternatives[0]?.id ?? 0)
    setError('')
  }
  const options = (list: Snapshot[]) => list.map(s => <option key={s.id} value={s.id}>#{s.id} / {s.git_commit.slice(0,10)} / {s.path}</option>)
  const controls = <><div className="comparison-controls">
    <label>Baseline snapshot<select disabled={busy} value={base?.id ?? ''} onChange={e => {setBase(Number(e.target.value)); setError('')}}>
      {!base && <option value="">Select a compatible baseline</option>}{options(compatible)}</select></label>
    <label>Target snapshot<select disabled={busy} value={target?.id ?? ''} onChange={e => chooseTarget(Number(e.target.value))}>
      {!target && <option value="">Select target</option>}{options(snapshots)}</select></label>
    <button className="primary" disabled={busy || !base || !target} onClick={compare}>{busy ? 'Comparing…' : 'Compare snapshots'}</button></div>
    {!base && <p className="muted">Select two distinct snapshots from the same repository and indexer version.</p>}
    {error && <p role="alert">{error}</p>}
    <details><summary>Saved comparisons</summary>
      {history.loading && <p>Loading history…</p>}{history.error && <p>{history.error} <button onClick={history.retry}>Retry history</button></p>}
      {history.data && <ul>{history.data.impact.filter(i => i.target_id === targetId).map(i => <li key={i.id}><a href={url(i.base_id,i.target_id,i.id)}>Report #{i.id}: baseline #{i.base_id} to target #{i.target_id}</a></li>)}</ul>}
      {history.data && !history.data.impact.some(i => i.target_id === targetId) && <p>No saved comparison for this target.</p>}
    </details></>
  return <>
    {saved && showSaved && !saved.report.file_moves && <p>This saved comparison predates move detection. <button disabled={busy} onClick={compare}>Compare again with move detection</button></p>}
    {saved ? <details className="comparison-setup"><summary>Change snapshots or open a saved report</summary>{controls}</details> : <section className="panel">{controls}</section>}
    {showSaved ? <Results key={saved.id} saved={saved} targetHistory={history}/> : <div className="empty">Compare the selected snapshots to inspect symbol changes and their evidence.</div>}
  </>
}

export default function Comparison({snapshots}: {snapshots: Snapshot[]}) {
  const query = new URLSearchParams(window.location.search)
  const explicit = query.get('impact')
  const create = query.has('new')
  const overview = useRecord<{comparisons:{id:number}[]}>(!explicit && !create && !query.has('sid') ? '/api/workspace/overview' : null)
  const targetId = Number(query.get('sid')) || snapshots[0]?.id
  const history = useRecord<History>(!explicit && !create && query.has('sid') && targetId ? `/api/snapshots/${targetId}/history` : null)
  const id = explicit ?? overview.data?.comparisons[0]?.id ?? history.data?.impact.filter(i => i.target_id === targetId && (!query.has('base') || i.base_id === Number(query.get('base')))).at(-1)?.id
  const record = useRecord<Saved>(id ? `/api/impact/${encodeURIComponent(id)}` : null)
  const snapshot = snapshots.find(s => s.id === (record.data?.target_id ?? targetId))
  return <div className="comparison"><header className="page-head"><div><h1>Snapshot comparison</h1>
    {record.data ? <p><strong>{snapshot?.path.split('/').filter(Boolean).at(-1) ?? `Snapshot #${record.data.target_id}`}</strong> / <code>{record.data.report.base_commit.slice(0,10)} → {record.data.report.target_commit.slice(0,10)}</code> / Impact #{record.data.id}</p>
      : <p className="muted">Trace changes from a baseline to a target snapshot.</p>}</div>
      {record.data && <div className="actions"><a className="button" href={`/graph?sid=${record.data.target_id}&impact=${record.data.id}`}>Open impact graph</a>
        <a className="button" href={`/api/impact/${record.data.id}/export`} download={`investigation-${record.data.id}.json`}>Export investigation</a></div>}</header>
    {id && record.error ? <p role="alert">{record.error} <button onClick={record.retry}>Retry report</button> <a href="/comparisons">New comparison</a></p>
      : overview.error || history.error ? <p role="alert">Could not load comparisons: {overview.error || history.error} <button onClick={overview.error ? overview.retry : history.retry}>Retry</button></p>
      : overview.loading || history.loading || (id && !record.data) ? <p>Loading saved comparison…</p> : <Workspace key={`${id ?? ''}:${snapshots.length > 0}`} snapshots={snapshots} saved={id ? record.data : null}/>}
  </div>
}
