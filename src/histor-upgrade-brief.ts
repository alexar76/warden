import { readFile } from 'node:fs/promises';
import { HISTOR_LOG_DID, verifyHistorDocument } from './histor-baseline.js';
import { HistorError, postHistorJson, type HistorCheck, type HistorOptions, type HistorQuery } from './histor.js';
import { mtlToolSetDigest } from './mtl.js';

const MAX_FILE_BYTES = 256 * 1024;
const MAX_REQUEST_BYTES = 16 * 1024;
const MAX_WORKFLOWS = 32;
const MAX_TOOLS = 128;
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;

interface Workflow {
  name: string;
  tools: string[];
}

interface WorkflowResult extends Workflow {
  status: 'retest' | 'unknown' | 'no_observed_change';
  affectedTools: string[];
  retest: { tool: string | null; check: string }[];
}

export type HistorUpgradeBrief =
  | { status: 'ready'; workflows: WorkflowResult[] }
  | { status: 'unavailable'; message: string };

function object(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(item => typeof item === 'string');
}

export async function readUpgradeWorkflows(path: string): Promise<Map<string, Workflow[]>> {
  const file = await readFile(path);
  if (file.length > MAX_FILE_BYTES) throw new Error('HISTOR upgrade brief workflows file exceeds 256 KiB');
  let value: unknown;
  try { value = JSON.parse(file.toString('utf8')); }
  catch { throw new Error('HISTOR upgrade brief workflows file must be JSON'); }
  const root = object(value), servers = object(root?.servers);
  if (!servers || Object.keys(root!).length !== 1 || !Object.keys(servers).length)
    throw new Error('HISTOR upgrade brief workflows file must contain a nonempty "servers" object');
  const result = new Map<string, Workflow[]>();
  for (const [alias, entries] of Object.entries(servers)) {
    if (!alias.trim() || !Array.isArray(entries) || !entries.length || entries.length > MAX_WORKFLOWS)
      throw new Error('Each server alias in the HISTOR upgrade brief needs 1–32 workflows');
    const workflows = entries.map((entry): Workflow => {
      const row = object(entry), name = row?.name, tools = row?.tools;
      if (!row || Object.keys(row).length !== 2 || typeof name !== 'string' || name.length > 256 || !name.trim() || /[\u0000-\u001f]/.test(name)
        || !strings(tools) || !tools.length || tools.length > MAX_TOOLS || tools.some(tool => !TOOL_NAME.test(tool)) || new Set(tools).size !== tools.length) {
        throw new Error('Each HISTOR upgrade brief workflow needs a name and a list of 1–128 distinct tool names');
      }
      return { name, tools };
    });
    if (new Set(workflows.flatMap(workflow => workflow.tools)).size > MAX_TOOLS)
      throw new Error('Each server in a HISTOR upgrade brief can select at most 128 tools in total');
    result.set(alias, workflows);
  }
  return result;
}

interface BriefChange {
  changeId: number;
  targetId: string;
  beforeToolSetDigest: string;
  afterToolSetDigest: string;
}

type BriefQuery = Pick<HistorQuery, 'endpoint' | 'package'> & { previousToolSetDigest: string; toolSetDigest: string };

/** A published pair, for this exact subject and these exact digests, in the signed /check response. */
export function signedBriefChange(answer: HistorCheck, query: BriefQuery, did = HISTOR_LOG_DID): BriefChange {
  const changeId = answer.changeEvidence?.changeId;
  const targetId = answer.target?.id;
  if (typeof changeId !== 'number' || !Number.isSafeInteger(changeId) || changeId <= 0 || !targetId || !/^[0-9a-f]{16}$/.test(targetId))
    throw new HistorError('HISTOR has no public change for this exact pair of definitions');
  if (answer.type !== 'histor.check/v1' || answer.issuer !== did || answer.query?.endpoint !== query.endpoint
    || answer.query?.package !== query.package || answer.query?.toolSetDigest !== query.toolSetDigest
    || answer.query?.previousToolSetDigest !== query.previousToolSetDigest || !verifyHistorDocument(answer, did)) {
    throw new HistorError('HISTOR change did not match the signed check for this exact pair of definitions');
  }
  return { changeId, targetId, beforeToolSetDigest: query.previousToolSetDigest, afterToolSetDigest: query.toolSetDigest };
}

function workflowResult(value: unknown, flow: Workflow): WorkflowResult {
  const row = object(value), status = row?.status, tools = row?.tools, affectedTools = row?.affectedTools;
  const selected = new Set(flow.tools);
  if (!row || (status !== 'retest' && status !== 'unknown' && status !== 'no_observed_change')
    || !strings(tools) || tools.length !== selected.size || new Set(tools).size !== tools.length || tools.some(tool => !selected.has(tool))
    || !strings(affectedTools) || affectedTools.some(tool => !selected.has(tool)) || new Set(affectedTools).size !== affectedTools.length || !Array.isArray(row.retest)) {
    throw new HistorError('HISTOR returned a workflow other than the one requested');
  }
  const retest = row.retest.map(item => {
    const entry = object(item), tool = entry?.tool, check = entry?.check;
    if (!(tool === null || (typeof tool === 'string' && selected.has(tool))) || typeof check !== 'string' || !check.trim() || check.length > 1024)
      throw new HistorError('HISTOR returned an invalid workflow retest item');
    return { tool, check };
  });
  return { ...flow, status, affectedTools, retest };
}

export async function requestUpgradeBrief(base: string, change: BriefChange, workflows: readonly Workflow[],
  before: readonly Record<string, unknown>[] | undefined, after: readonly Record<string, unknown>[], opts: HistorOptions): Promise<HistorUpgradeBrief> {
  // The freshly scanned tool names belong to the digest in the verified response. A name from the lock is
  // public evidence only when the stored definitions produce the exact reviewed digest as well.
  let publicBefore: readonly Record<string, unknown>[] = [];
  try { if (before && mtlToolSetDigest(before) === change.beforeToolSetDigest) publicBefore = before; }
  catch { /* an incomplete older lock can still compare names from the current public reading */ }
  const publicNames = new Set([...publicBefore, ...after].map(tool => tool.name));
  if (workflows.some(workflow => workflow.tools.some(tool => !publicNames.has(tool))))
    throw new HistorError('A selected tool is absent from both verified public definition sets');

  const body = { workflows: workflows.map(({ tools }, index) => ({ id: `workflow-${index + 1}`, tools })) };
  if (Buffer.byteLength(JSON.stringify(body)) > MAX_REQUEST_BYTES) throw new HistorError('HISTOR upgrade brief request exceeds 16 KiB');
  const path = `/api/v1/changes/${change.changeId}`;
  const briefUrl = new URL(`${path}/upgrade-brief`, base);
  const response = object(await postHistorJson(briefUrl, body, opts));
  const source = object(response?.source);
  const evidencePath = `${path}/evidence`;
  const deps = response?.dependencies;
  const dep = Array.isArray(deps) && deps.length === 1 ? object(deps[0]) : undefined;
  const rows = dep?.workflows;
  if (response?.format !== 'histor.upgrade-brief/v1' || source?.changeId !== change.changeId || source.targetId !== change.targetId
    || source.beforeToolSetDigest !== change.beforeToolSetDigest || source.afterToolSetDigest !== change.afterToolSetDigest
    || (source.evidenceUrl !== evidencePath && source.evidenceUrl !== new URL(evidencePath, briefUrl).href)
    || dep?.id !== change.targetId || !Array.isArray(rows) || rows.length !== workflows.length) {
    throw new HistorError('HISTOR upgrade brief does not describe the verified public change');
  }
  const rowsById = new Map(rows.map(row => [object(row)?.id, row]));
  return { status: 'ready', workflows: workflows.map((workflow, index) => workflowResult(rowsById.get(body.workflows[index]!.id), workflow)) };
}
