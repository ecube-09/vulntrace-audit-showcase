import { useEffect, useMemo, useState } from 'react';
import { type Snapshot, request, useRecord } from '../shared';
import './repositories.css';
import FileTree from './FileTree';
import CommitDetails from './CommitDetails';

type Declaration = {
  component_id: number;
  path: string;
  kind: string;
  qualified_name: string;
  line_start: number;
  line_end: number;
};
type FileRecord = { path: string; sha256: string | null; language: string | null; diagnostics: string[] };
type Excerpt = { start_line: number; line: number; lines: string[]; citation: string;total_lines:number;truncated:boolean };
const repoUrl = (repo: number) => `/repositories?repo=${repo}`;
const snapshotUrl = (sid: number) => `/repositories?sid=${sid}`;

function sourceKind(snapshot: Snapshot) {
  if (!('archived' in snapshot) || typeof snapshot.archived !== 'boolean') return '—';
  return snapshot.archived ? 'ZIP' : 'Git';
}

function MetadataCells({ snapshot }: { snapshot: Snapshot }) {
  return <><td>{sourceKind(snapshot)}</td><td>{snapshot.files ?? '—'}</td>
    <td>{snapshot.components ?? '—'}</td><td>{snapshot.created_at
      ? <time dateTime={snapshot.created_at}>{snapshot.created_at}</time> : '—'}</td></>;
}

const pythonToken = /(#.*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:False|None|True|and|as|assert|async|await|break|class|continue|def|del|elif|else|except|finally|for|from|global|if|import|in|is|lambda|nonlocal|not|or|pass|raise|return|try|while|with|yield)\b)/g;
function highlight(text: string) {
  return text.split(pythonToken).map((part, i) => {
    if (i % 2 === 0) return part;
    const kind = part.startsWith('#') ? 'comment' : /^["']/.test(part) ? 'string' : 'keyword';
    return <span className={`repo-${kind}`} key={i}>{part}</span>;
  });
}

function Source({ sid, path, initialLine }: { sid: number; path: string; initialLine: number }) {
  const [line, setLine] = useState(initialLine);
  const [radius,setRadius] = useState(2);
  const [attempt, retry] = useState(0);
  const [result, setResult] = useState<{ line: number; excerpt?: Excerpt; error?: string } | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    setResult(null);
    const query = new URLSearchParams({ path, line: String(line),context:String(radius) });
    request<Excerpt>(`/api/snapshots/${sid}/source?${query}`, { signal: controller.signal })
      .then(excerpt => {
        if (!controller.signal.aborted) setResult({ line, excerpt });
      })
      .catch(error => {
        if (!controller.signal.aborted) setResult({ line, error: String(error) });
      });
    return () => controller.abort();
  }, [sid, path, line, attempt,radius]);
  const excerpt = result?.line === line ? result.excerpt : undefined;
  return <section className="repo-source">
    <div className="toolbar"><h3>Source excerpt</h3>
      <form onSubmit={event => {
        event.preventDefault();
        setLine(Number(new FormData(event.currentTarget).get('line')));
      }}>
        <label>Line <input name="line" type="number" min="1" required defaultValue={initialLine} /></label>
        <button type="submit">Go</button>
      </form>
    </div>
    {excerpt ? <>
      <pre aria-label="Source excerpt" tabIndex={0}>{excerpt.lines.map((text, index) => {
        const n = excerpt.start_line + index;
        return <span className="repo-code-line" data-current={n === excerpt.line} key={n}><span className="repo-line-number">{n}</span><code>{/\.pyi?$/i.test(path) ? highlight(text) : text}</code>{'\n'}</span>;
      })}</pre>
      <div className="toolbar"><a href={excerpt.citation}>Open source citation</a>
        <button onClick={()=>setRadius(radius===2?25:2)}>{radius===2?'Read more source':'Compact excerpt'}</button>
        {radius>2 && <><button disabled={excerpt.start_line===1} onClick={()=>setLine(Math.max(1,line-51))}>Previous lines</button>
          <button disabled={excerpt.start_line+excerpt.lines.length>excerpt.total_lines} onClick={()=>setLine(Math.min(excerpt.total_lines,line+51))}>Next lines</button></>}</div>
      {excerpt.truncated && <p>Long lines shortened to 2,000 characters.</p>}
    </> : result?.line === line && result.error
      ? <p role="alert">{result.error} <button onClick={() => retry(attempt + 1)}>Retry</button></p>
      : <p role="status">Loading excerpt…</p>}
  </section>;
}

function Explorer({ snapshot, component, requestedFile }: { snapshot: Snapshot; component: string | null; requestedFile: string | null }) {
  const base = `/api/snapshots/${snapshot.id}`;
  const files = useRecord<FileRecord[]>(`${base}/files`);
  const components = useRecord<Declaration[]>(`${base}/components`);
  const [filter, setFilter] = useState('');
  const [choice, setChoice] = useState<{ path: string; line: number; cid?: number } | null>(null);
  const paths = useMemo(() => [...new Set([
    ...(files.data ?? []).map(f => f.path),
    ...(components.data ?? []).map(c => c.path),
  ])].sort(), [files.data, components.data]);
  const hasMatch = paths.some(path => path.toLowerCase().includes(filter.toLowerCase()));
  const linked = components.data?.find(c => String(c.component_id) === component);
  const path = choice?.path ?? linked?.path ?? (requestedFile ? paths.find(p => p === requestedFile) : paths[0]);
  const line = choice?.line ?? linked?.line_start ?? 1;
  const cid = choice ? choice.cid : linked?.component_id;
  const declarations = components.data?.filter(c => c.path === path) ?? [];
  const file = files.data?.find(f => f.path === path);
  return <section className="panel repo-explorer">
    <h2>File explorer</h2>
    {[files, components].map((record, i) => record.error && <p role="alert" key={i}>
      {i === 0 ? 'Files' : 'Declarations'}: {record.error} <button onClick={record.retry}>Retry</button>
    </p>)}
    {component && components.data && !linked && <p role="status">Component {component} was not found in this snapshot.</p>}
    {requestedFile && files.data && components.data && !paths.includes(requestedFile) &&
      <p role="status">File {requestedFile} was not found in this snapshot.</p>}
    <div className="repo-split">
      <aside>
        <label>Filter files<input type="search" value={filter} onChange={e => setFilter(e.target.value)} /></label>
        <FileTree paths={paths} selected={path} filter={filter} select={p => setChoice({ path: p, line: 1 })} />
        {!hasMatch && <p className="muted">{files.loading || components.loading ? 'Loading files…' : filter ? 'No matching files.' : 'No files available.'}</p>}
      </aside>
      {path && <div className="repo-file">
        <h3>{path}</h3>
        {file?.language && <p>Source language: {file.language}</p>}
        {file?.diagnostics?.map((warning, i) => <p key={i}>Index diagnostic: {warning}</p>)}
        {file?.sha256 && <details><summary>File digest</summary><code>SHA-256: {file.sha256}</code></details>}
        <h4>Declarations</h4>
        {declarations.length ? <ul className="repo-declarations">{declarations.map(c =>
          <li key={c.component_id}><button aria-pressed={cid === c.component_id} onClick={() =>
            setChoice({ path, line: c.line_start, cid: c.component_id })}>
            <span>{c.qualified_name}</span><small>{c.kind} · L{c.line_start}–{c.line_end}</small>
          </button></li>)}</ul>
          : <p className="muted">{components.data ? 'No indexed declarations.' : 'Declarations unavailable.'}</p>}
        {file?.sha256 === null ? <p className="muted">Source was not retained for this file.</p>
          : <Source key={`${path}:${line}:${cid ?? ''}`} sid={snapshot.id} path={path} initialLine={line} />}
      </div>}
    </div>
  </section>;
}

export default function Repositories({ snapshots }: { snapshots: Snapshot[] }) {
  const params = new URLSearchParams(window.location.search);
  const sid = params.get('sid');
  const repo = params.get('repo');
  const sorted = [...snapshots].sort((a, b) => b.id - a.id);
  const groups = new Map<number, Snapshot[]>();
  for (const s of sorted) {
    const group = groups.get(s.repository_id);
    if (group) group.push(s);
    else groups.set(s.repository_id, [s]);
  }
  const selected = sorted.find(s => String(s.id) === sid);
  const group = groups.get(Number(repo));
  if ((sid !== null && !selected) || (sid === null && repo !== null && !group))
    return <section className="empty"><h1>{sid !== null ? 'Snapshot' : 'Repository'} not found</h1><a href="/repositories">All repositories</a></section>;
  if (selected) return <div className="repo-page">
    <nav className="toolbar" aria-label="Breadcrumb"><a href="/repositories">Repositories</a> / <a href={repoUrl(selected.repository_id)}>Repository #{selected.repository_id}</a></nav>
    <header className="page-head"><div><h1>Snapshot #{selected.id}</h1><code>{selected.path}</code></div><a href={`/inspect/${selected.id}`}>Open inspector</a></header>
    <dl className="panel repo-facts">{Object.entries({
      Source: sourceKind(selected), Commit: selected.git_commit, 'Index version': selected.index_version,
      Created: selected.created_at, Files: selected.files, Components: selected.components,
    }).map(([label, value]) => value != null && <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
    <CommitDetails sid={selected.id}/>
    <nav className="toolbar" aria-label="Snapshot tools">
      <a href={`/graph?sid=${sid}`}>Graph</a><a href={`/comparisons?sid=${sid}`}>Comparison</a><a href={`/requirements?sid=${sid}`}>Requirements</a>
    </nav>
    <Explorer key={params.toString()} snapshot={selected} component={params.get('component')} requestedFile={params.get('file')} />
  </div>;
  return <div className="repo-page">
    {group && <a href="/repositories">All repositories</a>}
    <header className="page-head"><div><h1>{group ? `Repository #${repo}` : 'Repositories'}</h1>
      <p className="muted">{group ? group[0].path : 'Browse indexed repositories and their snapshots.'}</p></div>
      <a className="primary" href="/intake">Open intake</a>
    </header>
    {!groups.size ? <p className="empty">No indexed repositories. Open intake to add the first snapshot.</p> :
      <section className="panel table-scroll">
        {group ? <table><thead><tr><th>Snapshot</th><th>Commit</th><th>Index version</th><th>Source</th><th>Files</th><th>Components</th><th>Created</th></tr></thead><tbody>
          {group.map(s => <tr key={s.id}><td><a href={snapshotUrl(s.id)}>Snapshot #{s.id}</a></td><td><code title={s.git_commit}>{s.git_commit.slice(0, 12)}</code></td><td>{s.index_version}</td><MetadataCells snapshot={s} /></tr>)}
        </tbody></table> : <table><caption>Latest snapshot for each repository</caption><thead><tr><th>Repository path</th><th>Snapshots</th><th>Latest snapshot</th><th>Source</th><th>Files</th><th>Components</th><th>Created</th></tr></thead><tbody>
          {Array.from(groups, ([rid, rows]) => <tr key={rid}><td><a href={repoUrl(rid)}>{rows[0].path}</a></td><td>{rows.length}</td><td><a href={snapshotUrl(rows[0].id)}>#{rows[0].id}</a></td><MetadataCells snapshot={rows[0]} /></tr>)}
        </tbody></table>}
      </section>}
  </div>;
}
