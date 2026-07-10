"""Joern-based call/data-flow tracer for Semgrep findings.

Purpose:
    Semgrep finds suspicious sinks/config findings.
    This file decides whether Joern can build a graph for each finding.

Behavior:
    - If Joern can trace a finding, return graph_available=True.
    - If Joern cannot trace it, keep the Semgrep finding but graph_available=False.
    - Config/static findings such as Dockerfile root user or YAML misconfig are kept
      as Semgrep-only findings.

Input:
    list[dict] Semgrep findings

Output:
    {
        "results": [...],
        "graph_results": [...],
        "semgrep_only_results": [...],
        "all_files": [...],
        "stats": {...}
    }
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from mythos_agent.scanner.joern_client import parse_project, run_script
from mythos_agent.scanner.source_models import get_broad_source_model

logger = logging.getLogger(__name__)

DEFAULT_MAX_DEPTH = 10
MAX_FLOWS_PER_SINK = 50
MAX_CALLERS_PER_DEPTH = 50

SUPPORTED_JOERN_LANGUAGES = {
    "java",
    "python",
    "javascript",
    "typescript",
    "csharp",
    "c",
    "cpp",
}

TEST_PATH_MARKERS = (
    "src/test/",
    "/tests/",
    "/test/",
    "/__tests__/",
    "/spec/",
)

CONFIG_FILE_SUFFIXES = {
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".conf",
    ".properties",
    ".xml",
}

CONFIG_FILE_NAMES = {
    "dockerfile",
    "containerfile",
}


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _normalize_language(language: str | None) -> str | None:
    if not language:
        return None

    normalized = language.strip().lower()

    aliases = {
        "js": "javascript",
        "jsx": "javascript",
        "ts": "typescript",
        "tsx": "typescript",
        "py": "python",
        "cs": "csharp",
        "c#": "csharp",
        "cc": "cpp",
        "cxx": "cpp",
        "c++": "cpp",
    }

    return aliases.get(normalized, normalized)


def _normalize_vuln_type(value: str | None) -> str | None:
    if not value:
        return None

    return (
        value.strip()
        .lower()
        .replace(" ", "_")
        .replace("-", "_")
        .replace("/", "_")
    )


def _is_test_path(path: str) -> bool:
    normalized = path.replace("\\", "/").lower()
    return any(marker in normalized for marker in TEST_PATH_MARKERS)


def _can_attempt_joern_trace(finding: dict[str, Any]) -> tuple[bool, str]:
    """Decide whether Joern should attempt tracing for this finding.

    This does not decide whether the finding is valid.
    It only decides whether a Joern graph can be attempted.
    """

    path = finding.get("path")
    start_line = finding.get("start_line")
    language = _normalize_language(finding.get("language"))

    if not path:
        return False, "missing-path"

    if _is_test_path(path):
        return False, "test-file-skipped"

    if not start_line:
        return False, "missing-start-line"

    file_name = Path(path).name.lower()
    suffix = Path(path).suffix.lower()

    if file_name in CONFIG_FILE_NAMES:
        return False, "config-or-dockerfile-no-call-graph"

    if suffix in CONFIG_FILE_SUFFIXES and language not in SUPPORTED_JOERN_LANGUAGES:
        return False, "config-file-no-call-graph"

    if not language:
        return False, "missing-language"

    if language not in SUPPORTED_JOERN_LANGUAGES:
        return False, f"unsupported-language:{language}"

    return True, "traceable"


def _prepare_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Semgrep finding before passing it to Joern."""

    prepared = dict(finding)

    prepared["language"] = _normalize_language(prepared.get("language"))
    prepared["vulnerability_type"] = _normalize_vuln_type(
        prepared.get("vulnerability_type")
    )
    prepared["start_line"] = _safe_int(prepared.get("start_line"))
    prepared["end_line"] = _safe_int(prepared.get("end_line"))

    return prepared


def _finding_key(finding: dict[str, Any]) -> tuple[Any, Any, Any, Any]:
    return (
        finding.get("path"),
        finding.get("start_line"),
        finding.get("sink_method"),
        finding.get("check_id"),
    )


def _no_graph_result(
    finding: dict[str, Any],
    reason: str,
    trace: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "finding": finding,
        "graph_available": False,
        "reason": reason,
        "trace": trace,
    }


def _scala_string(value: Any) -> str:
    text = "" if value is None else str(value)

    return (
        '"'
        + text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
        + '"'
    )


def _scala_option_string(value: Any) -> str:
    if value is None or value == "":
        return "None"

    return f"Some({_scala_string(value)})"


def _scala_list(values: list[Any]) -> str:
    clean_values = [value for value in values if value is not None and str(value)]
    if not clean_values:
        return "List.empty[String]"

    return "List(" + ", ".join(_scala_string(value) for value in clean_values) + ")"


def _build_scala_sinks_literal(findings: list[dict[str, Any]]) -> str:
    """Convert Python Semgrep findings into Scala SinkInput literals."""

    items: list[str] = []

    for finding in findings:
        source_model = get_broad_source_model(finding.get("language"))

        entry_markers = list(source_model.get("entry_markers", []))
        source_calls = list(source_model.get("source_calls", []))
        source_fields = list(source_model.get("source_fields", []))

        entry_param_is_source = bool(source_model.get("entry_param_is_source", True))
        method_param_broad_origin = bool(
            source_model.get("method_param_broad_origin", True)
        )

        items.append(
            "SinkInput("
            f"path = {_scala_string(finding.get('path'))}, "
            f"startLine = {_safe_int(finding.get('start_line'))}, "
            f"endLine = {_safe_int(finding.get('end_line'))}, "
            f"sinkMethod = {_scala_option_string(finding.get('sink_method'))}, "
            f"language = {_scala_option_string(finding.get('language'))}, "
            f"vulnerabilityType = {_scala_option_string(finding.get('vulnerability_type'))}, "
            f"checkId = {_scala_option_string(finding.get('check_id'))}, "
            f"matchedCode = {_scala_option_string(finding.get('matched_code'))}, "
            f"sourceCalls = {_scala_list(source_calls)}, "
            f"sourceFields = {_scala_list(source_fields)}, "
            f"entryMarkers = {_scala_list(entry_markers)}, "
            f"entryParamIsSource = {str(entry_param_is_source).lower()}, "
            f"methodParamBroadOrigin = {str(method_param_broad_origin).lower()}"
            ")"
        )

    if not items:
        return "List.empty[SinkInput]"

    return "List(\n  " + ",\n  ".join(items) + "\n)"


_JOERN_TRACE_SCRIPT_TEMPLATE = r'''
import scala.util.Try
import io.shiftleft.semanticcpg.language._
import io.shiftleft.codepropertygraph.generated.nodes
import io.joern.dataflowengineoss.language._

importCpg("cpg.bin")

try {
  run.ossdataflow
} catch {
  case _: Throwable =>
}

case class SinkInput(
  path: String,
  startLine: Int,
  endLine: Int,
  sinkMethod: Option[String],
  language: Option[String],
  vulnerabilityType: Option[String],
  checkId: Option[String],
  matchedCode: Option[String],
  sourceCalls: List[String],
  sourceFields: List[String],
  entryMarkers: List[String],
  entryParamIsSource: Boolean,
  methodParamBroadOrigin: Boolean
)

case class FlowEvidence(
  sourceKind: String,
  flow: String
)

case class ChainNode(
  name: String,
  filePath: String,
  line: Int,
  nodeType: String,
  code: String
)

case class TraceResult(
  path: String,
  startLine: Int,
  sinkMethod: Option[String],
  checkId: Option[String],
  sinkCall: String,
  dataFlows: List[FlowEvidence],
  callChain: List[ChainNode],
  graphAvailable: Boolean,
  confidence: String,
  reason: String
)

val sinks: List[SinkInput] = __SINKS_LITERAL__
val maxDepth: Int = __MAX_DEPTH__
val maxFlowsPerSink: Int = __MAX_FLOWS_PER_SINK__
val maxCallersPerDepth: Int = __MAX_CALLERS_PER_DEPTH__

def normPath(p: String): String =
  p.replace("\\", "/").stripPrefix("./").toLowerCase

def fileMatches(actual: String, expected: String): Boolean = {
  val a = normPath(actual)
  val e = normPath(expected)

  a == e ||
  a.endsWith("/" + e) ||
  a.endsWith(e) ||
  e.endsWith(a)
}

def safeCode(n: nodes.AstNode): String =
  Try(n.code).getOrElse("")

def safeLine(n: nodes.AstNode): Int =
  Try(n.lineNumber.get).getOrElse(0)

def safeFile(n: nodes.AstNode): String =
  Try(n.filename).getOrElse("")

def safeName(m: nodes.Method): String =
  Try(m.name).getOrElse("")

def safeMethodFullName(c: nodes.Call): String =
  Try(c.methodFullName).getOrElse("")

def safeCallName(c: nodes.Call): String =
  Try(c.name).getOrElse("")

def containsAny(text: String, values: List[String]): Boolean = {
  if (values.isEmpty) {
    false
  } else {
    val t = text.toLowerCase
    values.exists(v => t.contains(v.toLowerCase))
  }
}

def sinkMethodMatches(c: nodes.Call, sink: SinkInput): Boolean = {
  sink.sinkMethod match {
    case None => true
    case Some("") => true
    case Some(method) =>
      val wanted = method.toLowerCase
      val name = safeCallName(c).toLowerCase
      val fullName = safeMethodFullName(c).toLowerCase
      val code = safeCode(c).toLowerCase

      name == wanted ||
      fullName.endsWith("." + wanted) ||
      fullName.contains(wanted) ||
      code.contains(wanted)
  }
}

def findSinkCalls(sink: SinkInput): List[nodes.Call] = {
  val exact =
    cpg.call
      .filter { c =>
        fileMatches(safeFile(c), sink.path) &&
        safeLine(c) == sink.startLine &&
        sinkMethodMatches(c, sink)
      }
      .l

  if (exact.nonEmpty) {
    exact
  } else {
    cpg.call
      .filter { c =>
        fileMatches(safeFile(c), sink.path) &&
        safeLine(c) == sink.startLine
      }
      .l
  }
}

def containingMethodFor(sink: SinkInput): Option[nodes.Method] = {
  cpg.method
    .filter { m =>
      fileMatches(safeFile(m), sink.path) &&
      Try(m.lineNumber.get).getOrElse(Int.MaxValue) <= sink.startLine &&
      Try(m.lineNumberEnd.get).getOrElse(0) >= sink.startLine
    }
    .l
    .sortBy { m =>
      Try(m.lineNumberEnd.get).getOrElse(0) -
      Try(m.lineNumber.get).getOrElse(0)
    }
    .headOption
}

def isEntryPoint(m: nodes.Method, sink: SinkInput): Boolean = {
  val methodName = safeName(m)
  val methodCode = safeCode(m)
  val annotations = Try(m.annotation.name.l).getOrElse(List.empty)

  containsAny(methodName, sink.entryMarkers) ||
  containsAny(methodCode, sink.entryMarkers) ||
  annotations.exists(a => containsAny(a, sink.entryMarkers))
}

def sourceCallsFor(sink: SinkInput): List[nodes.Call] = {
  cpg.call
    .filter { c =>
      containsAny(safeCallName(c), sink.sourceCalls) ||
      containsAny(safeMethodFullName(c), sink.sourceCalls) ||
      containsAny(safeCode(c), sink.sourceCalls)
    }
    .l
}

def sourceIdentifiersFor(sink: SinkInput): List[nodes.Identifier] = {
  cpg.identifier
    .filter { i =>
      containsAny(Try(i.name).getOrElse(""), sink.sourceFields) ||
      containsAny(safeCode(i), sink.sourceFields)
    }
    .l
}

def entryParamsFor(sink: SinkInput): List[nodes.MethodParameterIn] = {
  if (!sink.entryParamIsSource) {
    List.empty[nodes.MethodParameterIn]
  } else {
    cpg.method
      .filter(m => isEntryPoint(m, sink))
      .parameter
      .l
  }
}

def broadMethodParamsFor(sink: SinkInput): List[nodes.MethodParameterIn] = {
  if (!sink.methodParamBroadOrigin) {
    List.empty[nodes.MethodParameterIn]
  } else {
    cpg.method.parameter.l
  }
}

def flowsFromCalls(
  sinkArg: nodes.Expression,
  sources: List[nodes.Call],
  sourceKind: String
): List[FlowEvidence] = {
  Try {
    List(sinkArg)
      .toTraversal
      .reachableByFlows(sources.toTraversal)
      .l
      .map(f => FlowEvidence(sourceKind, f.toString))
  }.getOrElse(List.empty)
}

def flowsFromIdentifiers(
  sinkArg: nodes.Expression,
  sources: List[nodes.Identifier],
  sourceKind: String
): List[FlowEvidence] = {
  Try {
    List(sinkArg)
      .toTraversal
      .reachableByFlows(sources.toTraversal)
      .l
      .map(f => FlowEvidence(sourceKind, f.toString))
  }.getOrElse(List.empty)
}

def flowsFromParams(
  sinkArg: nodes.Expression,
  sources: List[nodes.MethodParameterIn],
  sourceKind: String
): List[FlowEvidence] = {
  Try {
    List(sinkArg)
      .toTraversal
      .reachableByFlows(sources.toTraversal)
      .l
      .map(f => FlowEvidence(sourceKind, f.toString))
  }.getOrElse(List.empty)
}

def dataFlowsForSinkCall(call: nodes.Call, sink: SinkInput): List[FlowEvidence] = {
  val args = Try(call.argument.l).getOrElse(List.empty)

  val sourceCalls = sourceCallsFor(sink)
  val sourceIdentifiers = sourceIdentifiersFor(sink)
  val entryParams = entryParamsFor(sink)
  val broadParams = broadMethodParamsFor(sink)

  args.flatMap { arg =>
    flowsFromCalls(arg, sourceCalls, "source_call") ++
    flowsFromIdentifiers(arg, sourceIdentifiers, "source_identifier_or_field") ++
    flowsFromParams(arg, entryParams, "entrypoint_parameter") ++
    flowsFromParams(arg, broadParams, "method_parameter_broad_origin")
  }
  .distinctBy(f => f.sourceKind + ":" + f.flow)
  .take(maxFlowsPerSink)
}

def reverseCallChainFrom(method: nodes.Method, sink: SinkInput): List[ChainNode] = {
  var chainNodes = List(
    ChainNode(
      safeName(method),
      safeFile(method),
      Try(method.lineNumber.get).getOrElse(0),
      "sink_method",
      safeCode(method)
    )
  )

  var currentMethods = List(method)
  var visited = Set(method.fullName)
  var hitEntry = false
  var depth = 0

  while (depth < maxDepth && currentMethods.nonEmpty && !hitEntry) {
    val callers =
      currentMethods
        .flatMap(m => Try(m.caller.l).getOrElse(List.empty))
        .filterNot(c => visited.contains(c.fullName))
        .distinctBy(_.fullName)

    if (callers.isEmpty) {
      currentMethods = List.empty[nodes.Method]
    } else {
      for (caller <- callers.take(maxCallersPerDepth)) {
        visited = visited + caller.fullName

        val nodeType =
          if (isEntryPoint(caller, sink)) "entrypoint"
          else "caller"

        chainNodes = chainNodes :+ ChainNode(
          safeName(caller),
          safeFile(caller),
          Try(caller.lineNumber.get).getOrElse(0),
          nodeType,
          safeCode(caller)
        )

        if (nodeType == "entrypoint") {
          hitEntry = true
        }
      }

      currentMethods = callers.take(maxCallersPerDepth).toList
      depth += 1
    }
  }

  chainNodes
}

var traces = List.empty[TraceResult]

for (sink <- sinks) {
  val sinkCalls = findSinkCalls(sink)

  if (sinkCalls.isEmpty) {
    traces = traces :+ TraceResult(
      sink.path,
      sink.startLine,
      sink.sinkMethod,
      sink.checkId,
      "",
      List.empty[FlowEvidence],
      List.empty[ChainNode],
      false,
      "low",
      "no-call-found-at-semgrep-line"
    )
  } else {
    val sinkCall = sinkCalls.head
    val maybeMethod = containingMethodFor(sink)

    val flows = dataFlowsForSinkCall(sinkCall, sink)

    val chain =
      maybeMethod match {
        case Some(m) => reverseCallChainFrom(m, sink)
        case None => List.empty[ChainNode]
      }

    val hasEntry = chain.exists(_.nodeType == "entrypoint")
    val hasFlow = flows.nonEmpty
    val hasCallChain = chain.length > 1

    val graphAvailable =
      hasFlow || hasCallChain

    val confidence =
      if (hasFlow && hasEntry) "high"
      else if (hasFlow) "medium"
      else if (hasCallChain) "reachable_only"
      else "low"

    val reason =
      if (graphAvailable) "trace-created"
      else "sink-found-but-no-flow-or-call-chain"

    traces = traces :+ TraceResult(
      sink.path,
      sink.startLine,
      sink.sinkMethod,
      sink.checkId,
      safeCode(sinkCall),
      flows,
      chain,
      graphAvailable,
      confidence,
      reason
    )
  }
}

def escJson(s: String): String =
  s
    .replace("\\", "\\\\")
    .replace("\"", "\\\"")
    .replace("\n", "\\n")
    .replace("\r", "\\r")
    .replace("\t", "\\t")

def optStr(o: Option[String]): String =
  o.map(v => "\"" + escJson(v) + "\"").getOrElse("null")

def flowToJson(f: FlowEvidence): String =
  "{" +
    "\"source_kind\":\"" + escJson(f.sourceKind) + "\"," +
    "\"flow\":\"" + escJson(f.flow) + "\"" +
  "}"

def nodeToJson(n: ChainNode): String =
  "{" +
    "\"name\":\"" + escJson(n.name) + "\"," +
    "\"file_path\":\"" + escJson(n.filePath) + "\"," +
    "\"line\":" + n.line + "," +
    "\"type\":\"" + escJson(n.nodeType) + "\"," +
    "\"code\":\"" + escJson(n.code) + "\"" +
  "}"

def traceToJson(t: TraceResult): String =
  "{" +
    "\"path\":\"" + escJson(t.path) + "\"," +
    "\"start_line\":" + t.startLine + "," +
    "\"sink_method\":" + optStr(t.sinkMethod) + "," +
    "\"check_id\":" + optStr(t.checkId) + "," +
    "\"sink_call\":\"" + escJson(t.sinkCall) + "\"," +
    "\"graph_available\":" + t.graphAvailable + "," +
    "\"confidence\":\"" + escJson(t.confidence) + "\"," +
    "\"reason\":\"" + escJson(t.reason) + "\"," +
    "\"data_flows\":[" + t.dataFlows.map(flowToJson).mkString(",") + "]," +
    "\"call_chain\":[" + t.callChain.map(nodeToJson).mkString(",") + "]" +
  "}"

val output =
  "{" +
    "\"traces\":[" + traces.map(traceToJson).mkString(",") + "]" +
  "}"

println("===JOERN_TRACE_OUTPUT===")
println(output)
println("===END_JOERN_TRACE_OUTPUT===")
'''


def _parse_trace_output(stdout: str) -> dict[str, Any]:
    start_marker = "===JOERN_TRACE_OUTPUT==="
    end_marker = "===END_JOERN_TRACE_OUTPUT==="

    start_idx = stdout.find(start_marker)
    end_idx = stdout.find(end_marker)

    if start_idx == -1 or end_idx == -1:
        logger.warning("Joern trace output markers not found")
        return {"traces": []}

    json_str = stdout[start_idx + len(start_marker) : end_idx].strip()

    try:
        return json.loads(json_str)
    except json.JSONDecodeError as exc:
        logger.error("Failed to parse Joern trace JSON: %s", exc)
        logger.debug("Raw Joern trace JSON: %s", json_str[:2000])
        return {"traces": []}


async def _run_joern_for_traceable_findings(
    clone_dir: str,
    traceable_findings: list[dict[str, Any]],
    max_depth: int,
) -> dict[str, Any]:
    if not traceable_findings:
        return {"traces": []}

    parse_result = await parse_project(clone_dir)

    if parse_result.get("return_code") != 0:
        logger.error("joern-parse failed: %s", parse_result.get("stderr", ""))

        return {
            "traces": [
                {
                    "path": finding.get("path"),
                    "start_line": finding.get("start_line"),
                    "sink_method": finding.get("sink_method"),
                    "check_id": finding.get("check_id"),
                    "sink_call": "",
                    "graph_available": False,
                    "confidence": "low",
                    "reason": "joern-parse-failed",
                    "data_flows": [],
                    "call_chain": [],
                }
                for finding in traceable_findings
            ]
        }

    sinks_literal = _build_scala_sinks_literal(traceable_findings)

    script_content = (
        _JOERN_TRACE_SCRIPT_TEMPLATE
        .replace("__SINKS_LITERAL__", sinks_literal)
        .replace("__MAX_DEPTH__", str(max_depth))
        .replace("__MAX_FLOWS_PER_SINK__", str(MAX_FLOWS_PER_SINK))
        .replace("__MAX_CALLERS_PER_DEPTH__", str(MAX_CALLERS_PER_DEPTH))
    )

    script_path = Path(clone_dir) / "_mythical_trace.sc"
    script_path.write_text(script_content, encoding="utf-8")

    try:
        result = await run_script(clone_dir, str(script_path))

        stdout = result.get("stdout", "")
        stderr = result.get("stderr", "")

        if result.get("return_code") != 0:
            logger.warning("Joern trace script returned non-zero: %s", stderr[:2000])

        return _parse_trace_output(stdout)

    finally:
        try:
            script_path.unlink(missing_ok=True)
        except Exception:
            logger.debug("Failed to remove temporary Joern script", exc_info=True)


async def trace_semgrep_findings(
    clone_dir: str,
    semgrep_findings: list[dict[str, Any]],
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> dict[str, Any]:
    """Enrich Semgrep findings with Joern trace evidence when possible.

    Every Semgrep finding is returned.

    If graph_available=True:
        The UI can show a graph.

    If graph_available=False:
        The UI should show a normal Semgrep finding card.
    """

    prepared_findings = [_prepare_finding(finding) for finding in semgrep_findings]

    traceable_findings: list[dict[str, Any]] = []
    precomputed_results: dict[tuple[Any, Any, Any, Any], dict[str, Any]] = {}

    for finding in prepared_findings:
        can_trace, reason = _can_attempt_joern_trace(finding)
        key = _finding_key(finding)

        if can_trace:
            traceable_findings.append(finding)
        else:
            precomputed_results[key] = _no_graph_result(
                finding=finding,
                reason=reason,
                trace=None,
            )

    joern_result = await _run_joern_for_traceable_findings(
        clone_dir=clone_dir,
        traceable_findings=traceable_findings,
        max_depth=max_depth,
    )

    trace_by_key: dict[tuple[Any, Any, Any, Any], dict[str, Any]] = {}

    for trace in joern_result.get("traces", []):
        key = (
            trace.get("path"),
            trace.get("start_line"),
            trace.get("sink_method"),
            trace.get("check_id"),
        )
        trace_by_key[key] = trace

    final_results: list[dict[str, Any]] = []

    for finding in prepared_findings:
        key = _finding_key(finding)

        if key in precomputed_results:
            final_results.append(precomputed_results[key])
            continue

        trace = trace_by_key.get(key)

        if not trace:
            final_results.append(
                _no_graph_result(
                    finding=finding,
                    reason="joern-returned-no-trace",
                    trace=None,
                )
            )
            continue

        final_results.append(
            {
                "finding": finding,
                "graph_available": bool(trace.get("graph_available")),
                "reason": trace.get("reason", ""),
                "trace": trace,
            }
        )

    graph_results = [
        item for item in final_results
        if item.get("graph_available")
    ]

    semgrep_only_results = [
        item for item in final_results
        if not item.get("graph_available")
    ]

    all_files: set[str] = set()

    for item in final_results:
        finding = item.get("finding") or {}

        if finding.get("path"):
            all_files.add(finding["path"])

        trace = item.get("trace") or {}

        for node in trace.get("call_chain", []):
            file_path = node.get("file_path")
            if file_path:
                all_files.add(file_path)

    return {
        "results": final_results,
        "graph_results": graph_results,
        "semgrep_only_results": semgrep_only_results,
        "all_files": sorted(all_files),
        "stats": {
            "total_findings": len(prepared_findings),
            "attempted_joern": len(traceable_findings),
            "graph_available": len(graph_results),
            "semgrep_only": len(semgrep_only_results),
        },
    }


async def trace_call_chains(
    clone_dir: str,
    sinks: list[dict[str, Any]],
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> dict[str, Any]:
    """Backward-compatible wrapper.

    Older code may call trace_call_chains().
    Internally this now delegates to trace_semgrep_findings().
    """

    trace_result = await trace_semgrep_findings(
        clone_dir=clone_dir,
        semgrep_findings=sinks,
        max_depth=max_depth,
    )

    chains: list[dict[str, Any]] = []
    non_traceable_sinks: list[dict[str, Any]] = []
    file_to_chains: dict[str, list[dict[str, Any]]] = {}

    for item in trace_result.get("results", []):
        finding = item.get("finding") or {}
        trace = item.get("trace")

        if item.get("graph_available") and trace:
            chains.append(trace)

            path = trace.get("path")
            if path:
                file_to_chains.setdefault(path, []).append(trace)

            for node in trace.get("call_chain", []):
                file_path = node.get("file_path")
                if file_path:
                    file_to_chains.setdefault(file_path, []).append(trace)

        else:
            non_traceable_sinks.append(
                {
                    "path": finding.get("path"),
                    "start_line": finding.get("start_line"),
                    "sink_method": finding.get("sink_method"),
                    "check_id": finding.get("check_id"),
                    "reason": item.get("reason"),
                }
            )

    return {
        "chains": chains,
        "all_files": trace_result.get("all_files", []),
        "file_to_chains": file_to_chains,
        "non_traceable_sinks": non_traceable_sinks,
        "stats": trace_result.get("stats", {}),
    }