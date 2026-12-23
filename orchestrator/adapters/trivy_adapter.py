"""Trivy adapter — server mode. Faz scan de imagens, fs e config IaC.

Usa o servidor Trivy via HTTP (compose service `trivy`).
Para scan de imagem, dispara `trivy image --server <url>` no kali-toolbox e parseia JSON.
Pra simplificar Fase 2: invoca o `trivy` binário local com `--server` apontando pro container.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any
from uuid import uuid4

import structlog

from orchestrator.adapters.base import ScanIntegrityError
from orchestrator.domain.schemas import (
    AssetType,
    Confidence,
    Evidence,
    Finding,
    RawResults,
    ScanHandle,
    ScanStatus,
    Severity,
    Target,
)

log = structlog.get_logger(__name__)

_TRIVY_SEVERITY: dict[str, Severity] = {
    "UNKNOWN": Severity.LOW,
    "LOW": Severity.LOW,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}


class TrivyAdapter:
    """Roda trivy local apontando pro server compartilhado (cache de DB)."""

    name = "trivy"

    def __init__(
        self,
        trivy_bin: str | None = None,
        server_url: str | None = None,
    ) -> None:
        self.trivy_bin = trivy_bin or shutil.which("trivy") or "trivy"
        self.server_url = server_url
        self._tasks: dict[str, asyncio.Task[int]] = {}
        self._outputs: dict[str, Path] = {}

    async def health(self) -> bool:
        try:
            proc = await asyncio.create_subprocess_exec(
                self.trivy_bin,
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await proc.communicate()
            return proc.returncode == 0
        except OSError:  # binário ausente, sem permissão, e os primos do OSError
            return False

    async def start_scan(self, target: Target, options: dict[str, Any]) -> ScanHandle:
        out_path = Path(tempfile.mkdtemp(prefix="cai-trivy-")) / "out.json"

        # Modo: image | fs | config | repo
        mode = options.get("mode")
        if mode is None:
            mode = self._mode_for_target(target.asset_type)

        cmd: list[str] = [self.trivy_bin, mode]
        if self.server_url:
            cmd.extend(["--server", self.server_url])

        cmd.extend(["--format", "json", "--output", str(out_path), "--quiet"])

        if severity := options.get("severity"):
            cmd.extend(["--severity", severity])
        if scanners := options.get("scanners"):  # "vuln", "secret", "misconfig"
            cmd.extend(["--scanners", scanners])

        cmd.append(target.value)
        log.info("trivy.start_scan", cmd=cmd)

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )

        native_id = str(uuid4())
        self._outputs[native_id] = out_path

        async def _wait() -> int:
            _, erro = await proc.communicate()
            rc = proc.returncode or 0
            if rc != 0:
                # Sem isto o motivo some: o `--quiet` cala o stdout e o status FAILED
                # chega ao pipeline sem dizer se foi a base que não baixou, o alvo ou o
                # binário. O fim do stderr é o que diagnostica.
                log.warning(
                    "trivy.falhou",
                    rc=rc,
                    stderr=(erro or b"").decode("utf-8", errors="replace")[-2000:],
                )
            return rc

        self._tasks[native_id] = asyncio.create_task(_wait())
        return ScanHandle(
            adapter=self.name,
            native_id=native_id,
            metadata={"target": target.value, "mode": mode},
        )

    async def poll(self, handle: ScanHandle) -> ScanStatus:
        task = self._tasks.get(handle.native_id)
        if task is None:
            return ScanStatus.FAILED
        if not task.done():
            return ScanStatus.RUNNING
        return ScanStatus.DONE if task.result() == 0 else ScanStatus.FAILED

    async def cleanup(self, handle: ScanHandle) -> None:
        from orchestrator.adapters._cleanup import cleanup_subprocess_handle

        await cleanup_subprocess_handle(
            native_id=handle.native_id,
            tasks=self._tasks,
            output_paths=self._outputs,
            adapter_name=self.name,
        )

    async def fetch_results(self, handle: ScanHandle) -> RawResults:
        path = self._outputs.get(handle.native_id)
        if path is None or not path.exists():
            # `{"Results": []}` é a resposta canônica de "imagem sem CVE" — construí-la
            # a partir de "o trivy não escreveu nada" é inventar um laudo limpo. E o
            # trivy é o vetor INTEIRO de IMAGE.
            raise ScanIntegrityError(
                "trivy não produziu arquivo de saída: o scan não verificou a imagem. "
                "Zero CVEs aqui seria um laudo inventado."
            )
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise ScanIntegrityError(
                f"saída do trivy não é JSON válido ({e}): resultado não confiável."
            ) from e

        # Sem a chave `Results`, o `normalize` itera sobre `[]` e devolve zero CVEs —
        # mas isso NÃO é "imagem limpa": é o trivy não tendo identificado o artefato
        # (imagem scratch/distroless, sem OS nem gerenciador de pacote reconhecido).
        # Ele emite JSON válido com ArtifactName e Metadata, sai 0, e o laudo sai
        # "sem CVE". Curiosidade que confirma o risco: quando o trivy emite
        # `"Results": null` em vez de omitir a chave, o `for` estoura TypeError e o
        # scanner cai em `scanners_skipped` — honesto. Duas saídas da MESMA
        # ferramenta levavam a conclusões opostas.
        gaps: list[str] = []
        if isinstance(payload, dict) and payload.get("Results") is None:
            gaps.append(
                "o trivy não produziu nenhuma seção de resultado para este artefato "
                f"({payload.get('ArtifactName', '?')}, tipo "
                f"{payload.get('ArtifactType', '?')}): tipicamente imagem sem OS nem "
                "gerenciador de pacote reconhecido. Zero CVEs aqui significa que nada "
                "foi analisado, não que a imagem esteja limpa."
            )
        return RawResults(adapter=self.name, payload=payload, coverage_gaps=gaps)

    async def normalize(self, raw: RawResults) -> list[Finding]:
        findings: list[Finding] = []
        placeholder = uuid4()

        artifact = raw.payload.get("ArtifactName", "unknown")

        for result in raw.payload.get("Results") or []:
            target_in_result = result.get("Target", artifact)
            sub_target = Target(asset_type=AssetType.IMAGE, value=target_in_result)

            for v in result.get("Vulnerabilities", []) or []:
                sev = _TRIVY_SEVERITY.get(v.get("Severity", "LOW").upper(), Severity.LOW)
                cwe = v.get("CweIDs") or []

                findings.append(
                    Finding(
                        scan_id=placeholder,
                        target=sub_target,
                        source_tool=self.name,
                        source_rule_id=v.get("VulnerabilityID"),
                        vuln_id=v.get("VulnerabilityID"),
                        cwe=cwe,
                        title=(
                            f"{v.get('PkgName')} {v.get('InstalledVersion')}: "
                            f"{v.get('Title') or v.get('VulnerabilityID')}"
                        ),
                        description=v.get("Description", "")[:2000],
                        severity=sev,
                        confidence=Confidence.FIRM,
                        evidence=[
                            Evidence(
                                description=(
                                    f"Pacote vulnerável: {v.get('PkgName')} "
                                    f"{v.get('InstalledVersion')} → "
                                    f"{v.get('FixedVersion', '(sem fix)')}"
                                ),
                                snippet=v.get("PrimaryURL"),
                            )
                        ],
                        remediation=(
                            f"Atualizar {v.get('PkgName')} para {v.get('FixedVersion')}"
                            if v.get("FixedVersion")
                            else None
                        ),
                    )
                )

            # Misconfigurations (IaC, Dockerfile)
            for m in result.get("Misconfigurations", []) or []:
                sev = _TRIVY_SEVERITY.get(m.get("Severity", "LOW").upper(), Severity.LOW)
                findings.append(
                    Finding(
                        scan_id=placeholder,
                        target=Target(asset_type=AssetType.REPO, value=target_in_result)
                        if result.get("Target") and result.get("Class") == "config"
                        else sub_target,
                        source_tool=self.name,
                        source_rule_id=m.get("ID"),
                        title=m.get("Title", "Trivy misconfiguration"),
                        description=m.get("Description", ""),
                        severity=sev,
                        confidence=Confidence.FIRM,
                        evidence=[
                            Evidence(
                                description=m.get("Message", "(sem detalhe)"),
                                snippet=m.get("Resolution"),
                            )
                        ],
                        remediation=m.get("Resolution"),
                    )
                )

            # Secrets (no fs/repo scan)
            for s in result.get("Secrets", []) or []:
                sev = _TRIVY_SEVERITY.get(s.get("Severity", "HIGH").upper(), Severity.HIGH)
                findings.append(
                    Finding(
                        scan_id=placeholder,
                        target=sub_target,
                        source_tool=self.name,
                        source_rule_id=s.get("RuleID"),
                        # Três segredos distintos no MESMO arquivo casados pela mesma
                        # regra (`generic-api-key`) colapsavam numa chave só e dois
                        # sumiam. A linha os separa.
                        dedup_discriminator=str(s.get("StartLine") or ""),
                        title=f"Secret exposto: {s.get('Title')}",
                        description=f"Linha {s.get('StartLine')}: {s.get('Match', '')[:300]}",
                        severity=sev,
                        confidence=Confidence.FIRM,
                        evidence=[
                            Evidence(
                                description=f"{s.get('Category')}: {s.get('Title')}",
                                snippet=s.get("Match"),
                            )
                        ],
                    )
                )

        log.info("trivy.normalize_done", findings=len(findings), target=artifact)
        return findings

    @staticmethod
    def _mode_for_target(asset_type: AssetType) -> str:
        if asset_type == AssetType.IMAGE:
            return "image"
        if asset_type == AssetType.REPO:
            return "repo"
        return "fs"
