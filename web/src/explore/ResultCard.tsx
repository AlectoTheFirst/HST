/** The owner keys the card on the run. */

import { Suspense, lazy, useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { ELEMENT_WEIGHT, exploreApi } from "../api/explore";
import type { QueryResult, ResultGraph, ResultRow, RowState } from "../api/types";
import { useAiContext, useAiPaneId } from "../ai/context";
import { useDeviceNames, withDeviceNames } from "../shell/deviceNames";
import { readJson, writeJson } from "../shell/storage";
import { type CompareView, ROW_STATES, rootStates, snapshotOfRow } from "./compareModel";
import { captionFull, growSlots, MAX_GROWN_NODES, MAX_ROW_GRAPH_NODES, mergeGraphs, OTHER_SLOT, slots } from "./graphElements";
import { readPalette, watchTheme } from "./graphStyle";
import { DEFAULT_WIDTH, drawnIds, picture, PICTURE_CAP, type PictureDir } from "./lanes";
import { LanesPanel } from "./LanesPanel";
import { hasRowLinks, useResultSelection } from "./resultSelection";
import { ResultsTable, rowCountText } from "./ResultsTable";
import { ResultTree } from "./ResultTree";
import { keptRows, rowText } from "./rowValues";
import { adjacency, isPending, rootsOf } from "./treeModel";
import "./resultcard.css";

const QueryGraph = lazy(() => import("./QueryGraph"));

export type View = "table" | "tree" | "canvas";
const VIEWS: ReadonlyArray<readonly [View, string]> = [["table", "Table"], ["tree", "Tree"], ["canvas", "Canvas"]];
export const VIEW_KEY = "hst-explore-result-view";
export const PICTURE_KEY = "hst-explore-picture";
export const PICTURE_DIR_KEY = "hst-explore-picture-dir";

const EMPTY_ROWS: ResultRow[] = [];

function storedView(): View {
  const v = readJson<unknown>(VIEW_KEY, "tree");
  return v === "table" || v === "tree" || v === "canvas" ? v : "tree";
}

type ObjectPanel = (node: { labels: string[]; properties: Record<string, unknown> }) => React.ReactNode;

/** The row filter of a result, with the namer of the table cells. With
 *  `compare`, the filter also keeps the rows of 1 state. */
function useRowFilter(rows: readonly ResultRow[], compare?: CompareView) {
  const [text, setText] = useState("");
  const [state, setState] = useState<RowState | "">("");
  const names = useDeviceNames();
  const name = useCallback((t: string) => withDeviceNames(t, names), [names]);
  const kept = useMemo(() => {
    const byText = keptRows(rows, text, name);
    if (!compare || !state) return byText;
    return (byText ?? rows.map((_, i) => i)).filter((i) => compare.states[i] === state);
  }, [rows, text, name, compare, state]);
  const keep = useMemo(() => (kept ? new Set(kept) : null), [kept]);
  return { text, setText, state, setState, kept, keep, name };
}

function StateFilter({ compare, state, onChange }: {
  compare: CompareView;
  state: RowState | "";
  onChange: (state: RowState | "") => void;
}) {
  const id = useId();
  return (
    <>
      <label className="eyebrow rc-filter-label" htmlFor={id}>State</label>
      <select id={id} className="rc-state" value={state} onChange={(e) => onChange(e.target.value as RowState | "")}>
        <option value="">All</option>
        {ROW_STATES.map((s) => (
          <option key={s} value={s}>{`${s[0].toUpperCase()}${s.slice(1)} (${compare.counts[s]})`}</option>
        ))}
      </select>
    </>
  );
}

function RowFilter({ text, onChange }: { text: string; onChange: (text: string) => void }) {
  const id = useId();
  return (
    <>
      <label className="eyebrow rc-filter-label" htmlFor={id}>Filter rows</label>
      <input id={id} type="search" className="rc-filter" value={text} onChange={(e) => onChange(e.target.value)} />
    </>
  );
}

/** The ids of `rows` to load: the dropped ids that the view graph lacks, in
 *  requests of at most ELEMENT_WEIGHT, where a relationship weighs 2. */
export function rowRequests(
  rows: readonly ResultRow[],
  indexes: readonly number[],
  present: ReadonlySet<string>,
  rels: ReadonlySet<string>,
): { nodes: string[]; relationships: string[] }[] {
  const nodes = new Set<string>();
  const relationships = new Set<string>();
  for (const i of indexes) {
    for (const id of rows[i]?.dropped?.nodes ?? []) if (!present.has(id)) nodes.add(id);
    for (const id of rows[i]?.dropped?.relationships ?? []) if (!rels.has(id)) relationships.add(id);
  }
  const out: { nodes: string[]; relationships: string[] }[] = [];
  let cur = { nodes: [] as string[], relationships: [] as string[] };
  let weight = 0;
  const add = (id: string, w: number, list: "nodes" | "relationships") => {
    if (weight + w > ELEMENT_WEIGHT) {
      out.push(cur);
      cur = { nodes: [], relationships: [] };
      weight = 0;
    }
    cur[list].push(id);
    weight += w;
  };
  relationships.forEach((id) => add(id, 2, "relationships"));
  nodes.forEach((id) => add(id, 1, "nodes"));
  if (weight > 0) out.push(cur);
  return out;
}

/** With `compare`, the result holds the rows of 2 runs and each row has a state. */
export function ResultCard({ result, compare, onOpen, objectPanel }: {
  result: QueryResult | null;
  compare?: CompareView;
  onOpen: (uid: string) => void;
  objectPanel?: ObjectPanel;
}) {
  const base = result?.graph;
  if (!result) return <ResultsTable result={result} />;
  // Without graph nodes the table is the only view; the switch shows it.
  if (!base || base.nodes.length === 0) return <TableResult result={result} compare={compare} />;
  return <GraphResult result={result} compare={compare} base={base} onOpen={onOpen} objectPanel={objectPanel} />;
}

function TableResult({ result, compare }: { result: QueryResult; compare?: CompareView }) {
  const filter = useRowFilter(result.data ?? EMPTY_ROWS, compare);
  return (
    <div className="results result-card">
      <div className="rc-head">
        <span className="eyebrow tabletitle">{rowCountText(result)}</span>
        <RowFilter text={filter.text} onChange={filter.setText} />
        {compare && <StateFilter compare={compare} state={filter.state} onChange={filter.setState} />}
        <span className="rc-spacer" />
        <div className="segs" role="group" aria-label="Result view">
          {VIEWS.map(([v, label]) => (
            <button key={v} type="button" aria-pressed={v === "table"} className={v === "table" ? "on" : ""} disabled={v !== "table"}>
              {label}
            </button>
          ))}
        </div>
      </div>
      {result.truncated && (
        <div className="results-truncated" role="status">
          {compare ? "Partial comparison" : `More than ${result.data?.length ?? 0} rows`}
        </div>
      )}
      <ResultsTable bare result={result} shown={filter.kept} compare={compare} />
    </div>
  );
}

function GraphResult({ result, compare, base, onOpen, objectPanel }: {
  result: QueryResult;
  compare?: CompareView;
  base: ResultGraph;
  onOpen: (uid: string) => void;
  objectPanel?: ObjectPanel;
}) {
  const rows = result.data ?? EMPTY_ROWS;
  const [view, setViewState] = useState<View>(storedView);
  const [showPicture, setShowPicture] = useState<boolean>(() => readJson<boolean>(PICTURE_KEY, true) !== false);
  // rowNodes and rowRels: the ids that row loads added to the view graph.
  // oldNodes: the ids of the nodes of the older run of a comparison.
  const [state, setState] = useState(() => ({
    graph: base,
    slots: slots(base),
    rowNodes: new Set<string>() as ReadonlySet<string>,
    rowRels: new Set<string>() as ReadonlySet<string>,
    oldNodes: compare?.oldNodes ?? (new Set<string>() as ReadonlySet<string>),
  }));
  const stateRef = useRef(state);
  useEffect(() => {
    stateRef.current = state;
  }, [state]);
  const [palette, setPalette] = useState(readPalette);
  useEffect(() => watchTheme(() => setPalette(readPalette())), []);

  const setView = (v: View) => {
    setViewState(v);
    writeJson(VIEW_KEY, v);
  };
  const togglePicture = () => {
    setShowPicture((s) => {
      writeJson(PICTURE_KEY, !s);
      return !s;
    });
  };
  const addToGraph = useCallback((payload: ResultGraph, run?: string) => {
    setState((s) => {
      const graph = mergeGraphs(s.graph, payload);
      const kept = new Set(graph.nodes.map((n) => n.id));
      const oldNodes = run ? new Set([...s.oldNodes, ...payload.nodes.map((n) => n.id).filter((id) => kept.has(id))]) : s.oldNodes;
      return { ...s, graph, slots: growSlots(s.slots, graph), oldNodes };
    });
  }, []);
  const runOf = useCallback(
    (nodeId: string) => (compare && state.oldNodes.has(nodeId) ? compare.snapshot : undefined),
    [compare, state.oldNodes],
  );

  const filter = useRowFilter(rows, compare);
  const baseIds = useMemo(() => new Set(base.nodes.map((n) => n.id)), [base]);
  const present = useMemo(() => new Set([...baseIds, ...state.rowNodes]), [baseIds, state.rowNodes]);
  // the relationships of the query payload and of the row loads
  const resultRels = useMemo(() => new Set([...base.relationships.map((r) => r.id), ...state.rowRels]), [base, state.rowRels]);
  // each row lists the loaded nodes of its dropped ids after its payload nodes
  const linked = useMemo(
    () =>
      state.rowNodes.size === 0
        ? rows
        : rows.map((r) => {
            const extra = r.dropped?.nodes.filter((id) => state.rowNodes.has(id) && !r.nodes?.includes(id)) ?? [];
            return extra.length > 0 ? { ...r, nodes: [...(r.nodes ?? []), ...extra] } : r;
          }),
    [rows, state.rowNodes],
  );
  const linkedResult = useMemo(() => ({ ...result, data: linked }), [result, linked]);
  const sel = useResultSelection(linked, filter.keep);
  const adj = useMemo(() => adjacency(state.graph), [state.graph]);
  const { roots, rowsOfRoot, top, pending } = useMemo(
    () => rootsOf(linked, base, { present, rels: resultRels, keep: filter.keep }),
    [linked, base, present, resultRels, filter.keep],
  );
  const rowsFull = state.graph.nodes.length >= MAX_ROW_GRAPH_NODES;
  const textOfRow = useCallback((i: number) => (rows[i] ? rowText(rows[i], filter.name) : ""), [rows, filter.name]);
  const rowLoadable = useCallback((i: number) => !!rows[i] && isPending(rows[i], present, resultRels), [rows, present, resultRels]);

  // A row load merges past MAX_GROWN_NODES, up to MAX_ROW_GRAPH_NODES.
  const loadRows = useCallback(
    async (indexes: readonly number[]) => {
      const s0 = stateRef.current;
      const known = new Set([...base.relationships.map((r) => r.id), ...s0.rowRels]);
      const have = new Set([...base.nodes.map((n) => n.id), ...s0.rowNodes]);
      let missing = 0;
      // A compared row loads its nodes from the run that holds them.
      const bySnapshot = new Map<string | undefined, number[]>();
      for (const i of indexes) {
        const snapshot = compare ? snapshotOfRow(compare, i) : undefined;
        bySnapshot.set(snapshot, [...(bySnapshot.get(snapshot) ?? []), i]);
      }
      const asks = [...bySnapshot].flatMap(([snapshot, group]) =>
        rowRequests(rows, group, have, known).map((ask) => (snapshot ? { ...ask, snapshot } : ask)),
      );
      for (const ask of asks) {
        if (stateRef.current.graph.nodes.length >= MAX_ROW_GRAPH_NODES) throw new Error("Node limit reached");
        const { graph: got } = await exploreApi.elements(ask);
        const ids = new Set([...got.nodes.map((n) => n.id), ...got.relationships.map((r) => r.id)]);
        missing += [...ask.nodes, ...ask.relationships].filter((id) => !ids.has(id)).length;
        setState((s) => {
          const graph = mergeGraphs(s.graph, got, MAX_ROW_GRAPH_NODES);
          const kept = new Set(graph.nodes.map((n) => n.id));
          const keptRels = new Set(graph.relationships.map((r) => r.id));
          const added = got.nodes.map((n) => n.id).filter((id) => kept.has(id));
          return {
            graph,
            slots: growSlots(s.slots, graph),
            rowNodes: new Set([...s.rowNodes, ...added]),
            rowRels: new Set([...s.rowRels, ...got.relationships.map((r) => r.id).filter((id) => keptRels.has(id))]),
            oldNodes: compare && "snapshot" in ask && ask.snapshot === compare.snapshot ? new Set([...s.oldNodes, ...added]) : s.oldNodes,
          };
        });
      }
      if (missing > 0) throw new Error(compare ? "Not in the snapshot" : "Not in the current snapshot");
    },
    [base, rows, compare],
  );
  const rootTags = useCallback(
    (nodeId: string) => (compare ? rootStates(compare, rowsOfRoot.get(nodeId)) : []),
    [compare, rowsOfRoot],
  );
  const slotOf = useCallback((label: string) => state.slots.get(label) ?? OTHER_SLOT, [state.slots]);
  const rowLinks = hasRowLinks(rows);

  // The picked rows draw the picture. A focused node that this picture does not
  // show becomes the only seed.
  const rowDrawn = useMemo(() => drawnIds(adj, sel.rowSeeds), [adj, sel.rowSeeds]);
  const fromRows = sel.rowSeeds.length > 0 && (sel.focus === null || rowDrawn.has(sel.focus));
  const seeds = useMemo(() => (fromRows ? sel.rowSeeds : sel.focus !== null ? [sel.focus] : []), [fromRows, sel.rowSeeds, sel.focus]);
  const [openGroups, setOpenGroups] = useState<ReadonlySet<string>>(new Set());
  const toggleGroup = useCallback(
    (id: string) =>
      setOpenGroups((o) => {
        const next = new Set(o);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      }),
    [],
  );
  const [pictureDir, setPictureDir] = useState<PictureDir>(() => (readJson<unknown>(PICTURE_DIR_KEY, "tb") === "lr" ? "lr" : "tb"));
  const choosePictureDir = useCallback((dir: PictureDir) => {
    writeJson(PICTURE_DIR_KEY, dir);
    setPictureDir(dir);
  }, []);
  const [pictureWidth, setPictureWidth] = useState(DEFAULT_WIDTH);
  const pic = useMemo(
    () => picture(adj, seeds, slotOf, openGroups, PICTURE_CAP, { dir: pictureDir, width: pictureWidth }),
    [adj, seeds, slotOf, openGroups, pictureDir, pictureWidth],
  );
  const picked = [...sel.picked].sort((a, b) => a - b);
  const focusNode = sel.focus !== null ? adj.nodes.get(sel.focus) : undefined;
  const pictureTitle = fromRows
    ? picked.length <= 3
      ? `Row${picked.length === 1 ? "" : "s"} ${picked.map((r) => r + 1).join(", ")}`
      : `${picked.length} rows`
    : focusNode
      ? `Node ${captionFull(focusNode)}`
      : "";

  // S8: the focused node is the selection the AI pane reads
  const focusUid = sel.focus ? adj.nodes.get(sel.focus)?.properties.uid : undefined;
  useAiContext(
    useAiPaneId(),
    typeof focusUid === "string" && focusUid ? { selection: [{ kind: "graph_node", uid: focusUid, source: "selection" }] } : null,
  );

  const pictureShown = showPicture && view !== "canvas";
  const full = state.graph.nodes.length >= MAX_GROWN_NODES;

  return (
    <div className="results result-card">
      <div className="rc-head">
        <span className="eyebrow tabletitle">{rowCountText(result)}</span>
        {base.truncated && <span className="rc-partial">partial graph</span>}
        {view !== "canvas" && <RowFilter text={filter.text} onChange={filter.setText} />}
        {view !== "canvas" && compare && <StateFilter compare={compare} state={filter.state} onChange={filter.setState} />}
        <span className="rc-spacer" />
        {view === "table" && sel.picked.size > 0 && (
          <button type="button" className="secondary rc-small" onClick={() => setView("tree")}>Show in tree</button>
        )}
        {view !== "canvas" && (
          <button type="button" className="secondary rc-small" aria-pressed={showPicture} onClick={togglePicture}>Picture</button>
        )}
        <div className="segs" role="group" aria-label="Result view">
          {VIEWS.map(([v, label]) => (
            <button key={v} type="button" aria-pressed={view === v} className={view === v ? "on" : ""} onClick={() => setView(v)}>
              {label}
            </button>
          ))}
        </div>
      </div>
      {result.truncated && (
        <div className="results-truncated" role="status">
          {compare ? "Partial comparison" : `More than ${rows.length} rows`}
        </div>
      )}
      <div className={pictureShown ? "rc-body rc-with-picture" : "rc-body"}>
        <div className="rc-view">
          {view === "table" && (
            <ResultsTable
              bare
              result={linkedResult}
              shown={filter.kept}
              compare={compare}
              picked={sel.picked}
              hits={sel.hits}
              onPick={rowLinks ? sel.onPick : undefined}
            />
          )}
          {view === "tree" && (
            <ResultTree
              rows={linked}
              graph={state.graph}
              adj={adj}
              roots={roots}
              rowsOfRoot={rowsOfRoot}
              top={top}
              pending={pending}
              rowText={textOfRow}
              rowLoadable={rowLoadable}
              rowsFull={rowsFull}
              onLoadRows={loadRows}
              resultRels={resultRels}
              sel={sel}
              full={full}
              slotOf={slotOf}
              palette={palette}
              onGraph={addToGraph}
              onOpen={onOpen}
              objectPanel={objectPanel}
              rootTags={compare ? rootTags : undefined}
              runOf={compare ? runOf : undefined}
            />
          )}
          {view === "canvas" && (
            <Suspense fallback={<div className="hint">Loading</div>}>
              <QueryGraph graph={state.graph} onGraph={addToGraph} onOpen={onOpen} objectPanel={objectPanel} />
            </Suspense>
          )}
        </div>
        {pictureShown && (
          <LanesPanel
            pic={pic}
            nodes={adj.nodes}
            focus={sel.focus}
            title={pictureTitle}
            palette={palette}
            onDir={choosePictureDir}
            onWidth={setPictureWidth}
            onToggleGroup={toggleGroup}
            onFocus={sel.setFocus}
            onOpen={onOpen}
          />
        )}
      </div>
    </div>
  );
}
