#!/usr/bin/env python3
"""Organizador, sanitizador e sumarizador offline de logs de laboratório.

Projeto educacional DIO: Auditoria de Autenticação com Medusa e Kali Linux.

Garantias de segurança:
- Opera 100% offline, apenas lendo arquivos de log locais já existentes.
- Não executa ataques, não invoca o Medusa, não usa subprocess e não abre sockets.
- Mascara automaticamente senhas, cookies (PHPSESSID, Cookie, Set-Cookie),
  tokens anti-CSRF (user_token, csrf_token) e cabeçalhos Authorization.
- Nunca declara uma credencial como válida sem evidência independente:
  achados do Medusa são marcados como PENDENTE_VALIDACAO_INDEPENDENTE ou
  SUSPEITA_FALSO_POSITIVO conforme heurísticas de segurança.
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import Iterable, List, Optional, Sequence


REDACTED = "[REDACTED]"

# Expressões regulares para sanitização de dados sensíveis
_SANITIZE_PATTERNS: Sequence[tuple[re.Pattern[str], str]] = (
    # Campo Password do Medusa (preserva [SUCCESS] / [ERROR] ao final)
    (
        re.compile(r"(Password:\s*)(.+?)(\s+\[(?:SUCCESS|ERROR|WARNING|FAIL).*\]|\s*$)", re.IGNORECASE),
        rf"\1{REDACTED}\3",
    ),
    # Cookies comuns (PHPSESSID, JSESSIONID, sessionid, security)
    (
        re.compile(r"((?:PHPSESSID|JSESSIONID|sessionid|session_id)\s*=\s*)([^;\s&\"']+)", re.IGNORECASE),
        rf"\1{REDACTED}",
    ),
    # Cabeçalhos HTTP Cookie / Set-Cookie
    (
        re.compile(r"((?:Set-)?Cookie:\s*)(.+)$", re.IGNORECASE),
        rf"\1{REDACTED}",
    ),
    # Cabeçalho HTTP Authorization / Bearer
    (
        re.compile(r"(Authorization:\s*)(.+)$", re.IGNORECASE),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(r"(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE),
        rf"\1{REDACTED}",
    ),
    # Tokens anti-CSRF e parâmetros de token/senha em query/body
    (
        re.compile(r"((?:user_token|csrf_token|authenticity_token|access_token|token|password|passwd|pwd)\s*[=:]\s*)([^&\s;\"']+)", re.IGNORECASE),
        rf"\1{REDACTED}",
    ),
)

# Expressões regulares para parsing de logs
_MEDUSA_ACCOUNT_RE = re.compile(
    r"ACCOUNT\s+FOUND:\s*\[(?P<module>[^\]]+)\]\s*"
    r"Host:\s*(?P<host>\S+)\s+"
    r"User:\s*(?P<user>\S+)\s+"
    r"Password:\s*(?P<password>.+?)\s+"
    r"\[(?P<status>[^\]]+)\]",
    re.IGNORECASE,
)
_MEDUSA_ERROR_RE = re.compile(
    r"(?:ERROR|CRITICAL|WARNING):\s*(?P<message>.+)",
    re.IGNORECASE,
)
_NMAP_HOST_RE = re.compile(
    r"^Nmap scan report for\s+(?P<host>.+?)\s*$"
)
_NMAP_PORT_RE = re.compile(
    r"^(?P<port>\d+/(?:tcp|udp))\s+(?P<state>open|filtered|closed|open\|filtered)\s+"
    r"(?P<service>\S+)(?:\s+(?P<version>.*))?$"
)
_ENUM4LINUX_TARGET_RE = re.compile(r"^Target\s*\.+\s*(?P<host>\S+)", re.IGNORECASE)
_ENUM4LINUX_WORKGROUP_RE = re.compile(
    r"(?:Got domain/workgroup name|Workgroup)\s*[:=]\s*(?P<wg>\S+)",
    re.IGNORECASE,
)
_ENUM4LINUX_USER_RE = re.compile(r"user:\[(?P<user>[^\]]+)\]\s+rid:\[(?P<rid>[^\]]+)\]", re.IGNORECASE)
_ENUM4LINUX_SHARE_RE = re.compile(
    r"^\s*(?P<share>[A-Za-z0-9_.$ -]+?)\s+(?P<stype>Disk|IPC|Printer)\s*(?P<comment>.*)$"
)


@dataclass
class MedusaFinding:
    """Representa um achado sanitizado extraído de log do Medusa."""

    source_file: str
    line_number: int
    module: str
    host: str
    user: str
    raw_status: str
    validation_status: str = "PENDENTE_VALIDACAO_INDEPENDENTE"
    notes: str = ""


@dataclass
class LogErrorEvent:
    """Representa um erro ou alerta de configuração encontrado nos logs."""

    source_file: str
    line_number: int
    tool: str
    severity: str
    message: str


@dataclass
class NmapServiceRecord:
    """Representa uma porta/serviço mapeado em relatório do Nmap."""

    source_file: str
    host: str
    port: str
    state: str
    service: str
    version: str = ""


@dataclass
class Enum4linuxRecord:
    """Representa metadados sanitizados de uma saída do Enum4linux."""

    source_file: str
    target: str = "desconhecido"
    workgroup: str = ""
    users: List[str] = field(default_factory=list)
    shares: List[str] = field(default_factory=list)
    null_session_detected: bool = False
    password_policy_notes: List[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    """Estrutura consolidada de análise offline de logs."""

    generated_at_utc: str
    files_processed: List[dict] = field(default_factory=list)
    medusa_findings: List[MedusaFinding] = field(default_factory=list)
    errors_and_warnings: List[LogErrorEvent] = field(default_factory=list)
    nmap_services: List[NmapServiceRecord] = field(default_factory=list)
    enum4linux_records: List[Enum4linuxRecord] = field(default_factory=list)
    false_positive_alerts: List[str] = field(default_factory=list)
    total_lines_read: int = 0
    sanitized_lines_count: int = 0

    def to_dict(self) -> dict:
        return {
            "generated_at_utc": self.generated_at_utc,
            "summary": {
                "files_count": len(self.files_processed),
                "total_lines_read": self.total_lines_read,
                "sanitized_lines_count": self.sanitized_lines_count,
                "medusa_findings_count": len(self.medusa_findings),
                "nmap_services_count": len(self.nmap_services),
                "enum4linux_records_count": len(self.enum4linux_records),
                "errors_and_warnings_count": len(self.errors_and_warnings),
                "false_positive_alerts_count": len(self.false_positive_alerts),
            },
            "files_processed": self.files_processed,
            "medusa_findings": [asdict(item) for item in self.medusa_findings],
            "false_positive_alerts": self.false_positive_alerts,
            "nmap_services": [asdict(item) for item in self.nmap_services],
            "enum4linux_records": [asdict(item) for item in self.enum4linux_records],
            "errors_and_warnings": [asdict(item) for item in self.errors_and_warnings],
        }


def sanitize_line(line: str) -> tuple[str, bool]:
    """Mascara senhas, cookies e tokens em uma linha de log.

    Retorna uma tupla (linha_sanitizada, houve_mascaramento).
    """
    sanitized = line.rstrip("\r\n")
    changed = False
    for pattern, replacement in _SANITIZE_PATTERNS:
        new_text, count = pattern.subn(replacement, sanitized)
        if count > 0 and new_text != sanitized:
            changed = True
            sanitized = new_text
    return sanitized, changed


def detect_log_type(filename: str, sample_lines: Sequence[str]) -> str:
    """Detecta automaticamente o tipo de log com base no conteúdo e no nome."""
    joined = "\n".join(sample_lines[:80])
    lower_name = filename.lower()

    if "Medusa v" in joined or "ACCOUNT FOUND:" in joined or "medusa" in lower_name:
        return "medusa"
    if "Starting Nmap" in joined or "Nmap scan report for" in joined or "nmap" in lower_name:
        return "nmap"
    if "Starting enum4linux" in joined or "enum4linux" in lower_name or "rid:[" in joined:
        return "enum4linux"
    return "generic"


def _parse_medusa(filename: str, lines: Sequence[str], report: AnalysisReport) -> None:
    for idx, raw_line in enumerate(lines, start=1):
        line, changed = sanitize_line(raw_line)
        if changed:
            report.sanitized_lines_count += 1

        match = _MEDUSA_ACCOUNT_RE.search(line)
        if match:
            status_text = match.group("status").strip()
            module = match.group("module").strip().lower()
            host = match.group("host").strip()
            user = match.group("user").strip()

            validation_status = "PENDENTE_VALIDACAO_INDEPENDENTE"
            notes = "Confirmar manualmente via cliente nativo antes de considerar válido."

            lower_status = status_text.lower()
            if any(flag in lower_status for flag in ("guest", "anonymous", "possible", "false")):
                validation_status = "SUSPEITA_FALSO_POSITIVO"
                notes = (
                    "Indicador de sessão guest/anônima ou retorno ambíguo no log; "
                    "validar contexto real no cliente nativo."
                )

            report.medusa_findings.append(
                MedusaFinding(
                    source_file=filename,
                    line_number=idx,
                    module=module,
                    host=host,
                    user=user,
                    raw_status=status_text,
                    validation_status=validation_status,
                    notes=notes,
                )
            )
            continue

        err_match = _MEDUSA_ERROR_RE.search(line)
        if err_match:
            severity = "WARNING" if "warning" in line.lower() else "ERROR"
            report.errors_and_warnings.append(
                LogErrorEvent(
                    source_file=filename,
                    line_number=idx,
                    tool="medusa",
                    severity=severity,
                    message=err_match.group("message").strip(),
                )
            )


def _parse_nmap(filename: str, lines: Sequence[str], report: AnalysisReport) -> None:
    current_host = "desconhecido"
    for idx, raw_line in enumerate(lines, start=1):
        line, changed = sanitize_line(raw_line)
        if changed:
            report.sanitized_lines_count += 1

        host_match = _NMAP_HOST_RE.match(line)
        if host_match:
            current_host = host_match.group("host").strip()
            continue

        port_match = _NMAP_PORT_RE.match(line)
        if port_match:
            report.nmap_services.append(
                NmapServiceRecord(
                    source_file=filename,
                    host=current_host,
                    port=port_match.group("port").strip(),
                    state=port_match.group("state").strip(),
                    service=port_match.group("service").strip(),
                    version=(port_match.group("version") or "").strip(),
                )
            )
            continue

        if any(token in line.lower() for token in ("host seems down", "failed to resolve", "warning:")):
            report.errors_and_warnings.append(
                LogErrorEvent(
                    source_file=filename,
                    line_number=idx,
                    tool="nmap",
                    severity="WARNING",
                    message=line.strip(),
                )
            )


def _parse_enum4linux(filename: str, lines: Sequence[str], report: AnalysisReport) -> None:
    record = Enum4linuxRecord(source_file=filename)
    seen_users = set()
    seen_shares = set()

    for idx, raw_line in enumerate(lines, start=1):
        line, changed = sanitize_line(raw_line)
        if changed:
            report.sanitized_lines_count += 1

        target_match = _ENUM4LINUX_TARGET_RE.match(line)
        if target_match:
            record.target = target_match.group("host").strip()
            continue

        wg_match = _ENUM4LINUX_WORKGROUP_RE.search(line)
        if wg_match and not record.workgroup:
            record.workgroup = wg_match.group("wg").strip()
            continue

        if "null session" in line.lower() and "allows sessions" in line.lower():
            record.null_session_detected = True

        user_match = _ENUM4LINUX_USER_RE.search(line)
        if user_match:
            username = user_match.group("user").strip()
            if username and username not in seen_users:
                seen_users.add(username)
                record.users.append(username)
            continue

        share_match = _ENUM4LINUX_SHARE_RE.match(line)
        if share_match:
            share_name = share_match.group("share").strip()
            share_type = share_match.group("stype").strip()
            entry = f"{share_name} ({share_type})"
            if share_name and entry not in seen_shares and not share_name.startswith("-"):
                seen_shares.add(entry)
                record.shares.append(entry)
            continue

        lower_line = line.lower()
        if any(k in lower_line for k in ("minimum password length", "account lockout threshold", "lockout duration")):
            record.password_policy_notes.append(line.strip())
        elif "[e]" in lower_line or "error:" in lower_line:
            report.errors_and_warnings.append(
                LogErrorEvent(
                    source_file=filename,
                    line_number=idx,
                    tool="enum4linux",
                    severity="ERROR",
                    message=line.strip(),
                )
            )

    report.enum4linux_records.append(record)


def _parse_generic(filename: str, lines: Sequence[str], report: AnalysisReport) -> None:
    for idx, raw_line in enumerate(lines, start=1):
        line, changed = sanitize_line(raw_line)
        if changed:
            report.sanitized_lines_count += 1
        lower_line = line.lower()
        if any(word in lower_line for word in ("error", "fail", "denied", "timeout", "warning")):
            severity = "WARNING" if "warning" in lower_line else "ERROR"
            report.errors_and_warnings.append(
                LogErrorEvent(
                    source_file=filename,
                    line_number=idx,
                    tool="generic",
                    severity=severity,
                    message=line.strip(),
                )
            )


def _apply_false_positive_heuristics(report: AnalysisReport) -> None:
    """Sinaliza padrões estatísticos clássicos de falsos positivos no Medusa."""
    grouped: dict[tuple[str, str, str], List[MedusaFinding]] = defaultdict(list)
    for finding in report.medusa_findings:
        key = (finding.host, finding.module, finding.user)
        grouped[key].append(finding)

    for (host, module, user), findings in grouped.items():
        if len(findings) > 1:
            alert = (
                f"Múltiplos retornos positivos ({len(findings)}x) para o mesmo usuário "
                f"'{user}' no host {host} (módulo '{module}'): forte indício de falso positivo "
                f"(ex.: HTTP 200 sem DENY-SIGNAL adequado ou mapeamento guest)."
            )
            report.false_positive_alerts.append(alert)
            for item in findings:
                item.validation_status = "SUSPEITA_FALSO_POSITIVO"
                item.notes = (
                    f"{len(findings)} ocorrências positivas para o mesmo usuário; "
                    "revisar critério de falha do módulo e validar manualmente."
                )

    for finding in report.medusa_findings:
        if finding.validation_status == "SUSPEITA_FALSO_POSITIVO" and len(
            grouped[(finding.host, finding.module, finding.user)]
        ) == 1:
            report.false_positive_alerts.append(
                f"Achado em {finding.host} (módulo '{finding.module}', usuário '{finding.user}') "
                f"contém indicador de risco de falso positivo: '{finding.raw_status}'."
            )

    # Alertar se houver erros frequentes de conexão/reset (sinal de excesso de threads)
    reset_errors = [
        e for e in report.errors_and_warnings
        if any(k in e.message.lower() for k in ("reset", "timeout", "too many", "failed to connect", "429"))
    ]
    if reset_errors:
        report.false_positive_alerts.append(
            f"Detectados {len(reset_errors)} erro(s) de conexão/limite de taxa nos logs; "
            "pode haver falsos negativos por excesso de threads (-t) ou bloqueio defensivo."
        )


def collect_input_files(input_path: Path) -> List[Path]:
    """Coleta arquivos legíveis de um caminho único ou diretório (ordenados)."""
    if not input_path.exists():
        raise FileNotFoundError(f"Caminho de entrada não encontrado: {input_path}")
    if input_path.is_file():
        return [input_path]

    allowed_suffixes = {".log", ".txt", ".nmap", ".out"}
    files = [
        p for p in sorted(input_path.iterdir())
        if p.is_file() and (p.suffix.lower() in allowed_suffixes) and not p.name.startswith(".")
    ]
    return files


def analyze_paths(paths: Iterable[Path]) -> AnalysisReport:
    """Executa análise offline e sanitização sobre a lista de arquivos fornecida."""
    report = AnalysisReport(
        generated_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )

    for file_path in paths:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
        report.total_lines_read += len(lines)

        log_type = detect_log_type(file_path.name, lines)
        report.files_processed.append(
            {
                "file": file_path.name,
                "detected_type": log_type,
                "lines": len(lines),
            }
        )

        if log_type == "medusa":
            _parse_medusa(file_path.name, lines, report)
        elif log_type == "nmap":
            _parse_nmap(file_path.name, lines, report)
        elif log_type == "enum4linux":
            _parse_enum4linux(file_path.name, lines, report)
        else:
            _parse_generic(file_path.name, lines, report)

    _apply_false_positive_heuristics(report)
    return report


def render_markdown(report: AnalysisReport) -> str:
    """Renderiza o relatório consolidado sanitizado em formato Markdown."""
    lines: List[str] = [
        "# Relatório Consolidado e Sanitizado de Logs do Laboratório",
        "",
        f"- **Gerado em (UTC):** `{report.generated_at_utc}`",
        "- **Modo de operação:** Análise 100% offline (somente leitura de arquivos locais)",
        "- **Política de sanitização:** Ativa (senhas, cookies e tokens substituídos por `[REDACTED]`)",
        "- **Regra de validação:** Nenhum achado automatizado é declarado válido sem evidência independente.",
        "",
        "## 1. Resumo Executivo",
        "",
        "| Métrica | Quantidade |",
        "| :--- | :---: |",
        f"| Arquivos processados | {len(report.files_processed)} |",
        f"| Total de linhas analisadas | {report.total_lines_read} |",
        f"| Linhas com mascaramento aplicado | {report.sanitized_lines_count} |",
        f"| Eventos `[SUCCESS]` do Medusa (pendentes/suspeitos) | {len(report.medusa_findings)} |",
        f"| Serviços mapeados (Nmap) | {len(report.nmap_services)} |",
        f"| Relatórios SMB (Enum4linux) | {len(report.enum4linux_records)} |",
        f"| Erros e alertas de execução | {len(report.errors_and_warnings)} |",
        f"| Alertas de possível falso positivo/negativo | {len(report.false_positive_alerts)} |",
        "",
        "## 2. Arquivos Analisados",
        "",
        "| Arquivo | Tipo Detectado | Linhas |",
        "| :--- | :--- | :---: |",
    ]

    for item in report.files_processed:
        lines.append(f"| `{item['file']}` | `{item['detected_type']}` | {item['lines']} |")

    lines.extend(["", "## 3. Serviços Identificados (Nmap)", ""])
    if report.nmap_services:
        lines.extend([
            "| Arquivo | Host (Confirmar Escopo) | Porta | Estado | Serviço | Versão |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for svc in report.nmap_services:
            version = svc.version or "-"
            lines.append(
                f"| `{svc.source_file}` | `{svc.host}` | `{svc.port}` | `{svc.state}` | `{svc.service}` | {version} |"
            )
    else:
        lines.append("_Nenhum registro de portas Nmap encontrado nos arquivos analisados._")

    lines.extend(["", "## 4. Enumeração SMB (Enum4linux)", ""])
    if report.enum4linux_records:
        for rec in report.enum4linux_records:
            lines.append(f"### Arquivo: `{rec.source_file}` (Alvo: `{rec.target}`)")
            lines.append("")
            lines.append(f"- **Workgroup/Domínio:** `{rec.workgroup or 'não identificado'}`")
            lines.append(
                f"- **Sessão nula detectada:** `{'Sim' if rec.null_session_detected else 'Não informada'}`"
            )
            users_display = ", ".join(f"`{u}`" for u in rec.users) if rec.users else "nenhum listado"
            shares_display = ", ".join(f"`{s}`" for s in rec.shares) if rec.shares else "nenhum listado"
            lines.append(f"- **Usuários listados ({len(rec.users)}):** {users_display}")
            lines.append(f"- **Compartilhamentos ({len(rec.shares)}):** {shares_display}")
            if rec.password_policy_notes:
                lines.append("- **Notas de política de senhas:**")
                for note in rec.password_policy_notes:
                    lines.append(f"  - `{note}`")
            lines.append("")
    else:
        lines.append("_Nenhum arquivo Enum4linux encontrado._")

    lines.extend(["", "## 5. Achados do Medusa (Sanitizados e Sujeitos à Validação Independente)", ""])
    if report.medusa_findings:
        lines.extend([
            "| Arquivo | Linha | Módulo | Host | Usuário | Senha | Status no Log | Classificação | Observação |",
            "| :--- | :---: | :--- | :--- | :--- | :---: | :--- | :--- | :--- |",
        ])
        for f in report.medusa_findings:
            lines.append(
                f"| `{f.source_file}` | {f.line_number} | `{f.module}` | `{f.host}` | "
                f"`{f.user}` | `{REDACTED}` | `{f.raw_status}` | **{f.validation_status}** | {f.notes} |"
            )
    else:
        lines.append("_Nenhum evento `ACCOUNT FOUND` encontrado nos logs do Medusa._")

    lines.extend(["", "## 6. Alertas de Falsos Positivos e Anomalias", ""])
    if report.false_positive_alerts:
        for alert in report.false_positive_alerts:
            lines.append(f"- **Alerta:** {alert}")
    else:
        lines.append("_Nenhuma anomalia estatística automática detectada. Ainda assim, realize validação independente._")

    lines.extend(["", "## 7. Erros e Avisos Registrados nos Logs", ""])
    if report.errors_and_warnings:
        err_counter = Counter((e.tool, e.severity) for e in report.errors_and_warnings)
        summary_bits = ", ".join(f"`{tool}/{sev}`: {cnt}" for (tool, sev), cnt in sorted(err_counter.items()))
        lines.append(f"Distribuição: {summary_bits}")
        lines.append("")
        lines.extend([
            "| Arquivo | Linha | Ferramenta | Severidade | Mensagem Sanitizada |",
            "| :--- | :---: | :--- | :--- | :--- |",
        ])
        for err in report.errors_and_warnings:
            safe_msg = err.message.replace("|", "\\|")
            lines.append(
                f"| `{err.source_file}` | {err.line_number} | `{err.tool}` | `{err.severity}` | {safe_msg} |"
            )
    else:
        lines.append("_Nenhum erro ou aviso encontrado nos logs analisados._")

    lines.append("")
    return "\n".join(lines)


def write_csv(report: AnalysisReport, output_path: Path) -> None:
    """Exporta achados do Medusa e eventos de erro sanitizados em CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "record_type",
        "source_file",
        "line_number",
        "tool_or_module",
        "host",
        "user",
        "password",
        "status_or_severity",
        "validation_status",
        "details",
    ]
    with output_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in report.medusa_findings:
            writer.writerow(
                {
                    "record_type": "medusa_finding",
                    "source_file": f.source_file,
                    "line_number": f.line_number,
                    "tool_or_module": f.module,
                    "host": f.host,
                    "user": f.user,
                    "password": REDACTED,
                    "status_or_severity": f.raw_status,
                    "validation_status": f.validation_status,
                    "details": f.notes,
                }
            )
        for err in report.errors_and_warnings:
            writer.writerow(
                {
                    "record_type": "log_error",
                    "source_file": err.source_file,
                    "line_number": err.line_number,
                    "tool_or_module": err.tool,
                    "host": "",
                    "user": "",
                    "password": "",
                    "status_or_severity": err.severity,
                    "validation_status": "REVISAR_CONFIGURACAO",
                    "details": err.message,
                }
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Analisador e sanitizador offline de logs de laboratório (Medusa, Nmap e Enum4linux). "
            "Não executa ataques nem realiza conexões de rede."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Arquivo de log ou diretório contendo logs existentes (.log, .txt, .nmap, .out).",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Caminho do arquivo de relatório sanitizado a ser salvo.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "csv"),
        default="markdown",
        help="Formato de saída do relatório (padrão: markdown).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suprime mensagens informativas no stdout.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    output_path = Path(args.output)

    try:
        files = collect_input_files(input_path)
    except FileNotFoundError as exc:
        print(f"[ERRO] {exc}", file=sys.stderr)
        return 1

    if not files:
        print(f"[AVISO] Nenhum arquivo de log compatível encontrado em: {input_path}", file=sys.stderr)
        return 1

    report = analyze_paths(files)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if args.format == "markdown":
        output_path.write_text(render_markdown(report), encoding="utf-8")
    elif args.format == "json":
        output_path.write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    elif args.format == "csv":
        write_csv(report, output_path)

    if not args.quiet:
        print(
            f"[OK] {len(files)} arquivo(s) processado(s) offline -> "
            f"{output_path} ({args.format})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
