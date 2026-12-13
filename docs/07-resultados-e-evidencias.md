# 07 — Resultados Consolidados e Gestão de Evidências

Este documento consolida os resultados esperados e documentados do laboratório educacional (FTP, Web/DVWA e SMB), define o critério formal de **validação independente** para evitar declarações prematuras de credenciais válidas e estabelece o padrão de armazenamento sanitizado de evidências.

---

## 1. Objetivo

Apresentar uma visão unificada e auditável dos cenários avaliados no laboratório virtual, diferenciando claramente:

- **Achados pendentes de validação independente** (saídas automatizadas brutas);
- **Falsos positivos descartados** (ex.: HTTP `200 OK` ambíguo ou mapeamento *guest* no Samba);
- **Achados confirmados de forma independente** em cliente nativo, sempre com credenciais, cookies e tokens sanitizados (`[REDACTED]`).

---

## 2. Ferramentas

- **Medusa 2.3** (análise de saídas gravadas em log local).
- **Clientes nativos de confirmação independente:** `ftp`, `smbclient`, `curl` e navegador local no Kali Linux.
- **`scripts/log_analyzer.py`:** consolidação, sanitização automática e geração de resumos em Markdown, JSON e CSV sem executar testes de rede.

---

## 3. Pré-requisitos

1. Manter todos os arquivos brutos gerados no laboratório dentro de `logs/raw/` (ignorados no Git).
2. Confirmar que nenhum dado sensível (senhas reais, `PHPSESSID`, `user_token`, cabeçalhos `Cookie`/`Authorization`) permaneça em texto claro antes de mover resumos para `reports/` ou `docs/`.
3. Aplicar a regra obrigatória: **nenhuma credencial é classificada como válida sem evidência independente registrada**.

---

## 4. Procedimento de Consolidação

1. **Coleta organizada por atividade:** separar cada arquivo de saída por serviço (`nmap`, `enum4linux`, `ftp`, `dvwa`, `smb`) com carimbo de data/hora e confirmação do IP ativo do laboratório.
2. **Triagem automatizada offline:** processar os logs locais com `scripts/log_analyzer.py` para extrair estatísticas, mascarar segredos e destacar possíveis falsos positivos.
3. **Verificação independente:** para cada evento `[SUCCESS]` listado como `PENDENTE_VALIDACAO_INDEPENDENTE`, validar manualmente no cliente nativo correspondente dentro do laboratório isolado.
4. **Classificação final na matriz:** atualizar o status para `Confirmado (Validado)` ou `Descartado (Falso Positivo)`, documentando a evidência sanitizada e a causa raiz.

---

## 5. Comandos Documentados (Organização Offline de Evidências)

```bash
# Processar logs de exemplo sanitizados e gerar relatório consolidado em Markdown
python3 scripts/log_analyzer.py --input logs/examples --output reports/sample_summary.md --format markdown

# Exportar o mesmo resumo em JSON estruturado para auditoria ou integração
python3 scripts/log_analyzer.py --input logs/examples --output reports/sample_summary.json --format json

# Exportar tabela de eventos sanitizados em CSV
python3 scripts/log_analyzer.py --input logs/examples --output reports/sample_summary.csv --format csv
```

---

## 6. Explicação dos Parâmetros

| Parâmetro (`log_analyzer.py`) | Descrição |
| :--- | :--- |
| `--input <caminho>` | Arquivo individual ou diretório contendo logs existentes (Medusa, Nmap, Enum4linux). Somente leitura. |
| `--output <caminho>` | Caminho do relatório sanitizado a ser gerado. |
| `--format <markdown\|json\|csv>` | Define o formato de exportação do resumo consolidado. |
| `--strict-redact` | *(Ativo por padrão)* Garante mascaramento rigoroso de senhas, cookies e tokens em qualquer trecho incluído no relatório. |

---

## 7. Resultado Observado (Matriz Consolidada do Laboratório)

> [!NOTE]
> A tabela abaixo resume o comportamento documentado nos cenários sintéticos sanitizados (`logs/examples/`). Ao executar o laboratório em sua própria estação VirtualBox, substitua os dados locais em `logs/raw/` e gere seu relatório atualizado com `scripts/log_analyzer.py`.

| Cenário / Protocolo | Alvo Histórico (Confirmar) | Porta | Ferramenta / Módulo | Comportamento Observado | Validação Independente | Status de Conformidade |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Reconhecimento** | `192.168.56.101` e `192.168.56.104` | `21`, `80`, `139`, `445` | `nmap`, `enum4linux` | Portas de estudo mapeadas; enumeração SMB anônima ativa no Samba legado | Conferência local de portas/serviços nas VMs | Concluído |
| **Auditoria FTP** | `192.168.56.101` | `21/tcp` | Medusa `ftp` + cliente `ftp` | Fluxo `331`/`530`/`230` observado; eventos `[ERROR]` ao exagerar em `-t` | Obrigatória via `ftp <IP>` + comando `pwd` | Pendente até confirmação local / Exemplo sanitizado |
| **Cenário Web DVWA** | `192.168.56.104` | `80/tcp` | `curl`, navegador, Medusa `web-form` | `HTTP 200`/`302` sensíveis a `DENY-SIGNAL`; nível *High* bloqueia automação estática via `user_token` | Obrigatória via navegador local (cookies `[REDACTED]`) | Alta sensibilidade a falsos positivos documentada |
| **Password Spraying SMB** | `192.168.56.101` | `139/445` | `enum4linux`, Medusa `smbnt`, `smbclient` | Identificação de contas locais de lab e alerta para sessões *guest* (`map to guest`) | Obrigatória via `smbclient -L //IP -U <user>` | Falso positivo de *guest* sinalizado automaticamente |

---

## 8. Evidências

- **Logs sintéticos sanitizados de demonstração:** [logs/examples/](../logs/examples/)
- **Relatório sanitizado gerado pelo analisador:** [reports/sample_summary.md](../reports/sample_summary.md)

### Checklist de Revisão Antes de Publicar Qualquer Evidência

- [ ] Nenhum endereço IP público ou externo aparece nos arquivos.
- [ ] Nenhuma senha real (ou de laboratório sensível) aparece sem `[REDACTED]`.
- [ ] Nenhum cookie (`PHPSESSID`, `Cookie`, `Set-Cookie`) ou token (`user_token`, `Authorization`) foi incluído.
- [ ] Todo achado marcado como válido possui nota de validação independente em cliente nativo.

---

## 9. Análise Técnica

Consolidar evidências em uma matriz padronizada evidencia dois padrões centrais da engenharia de segurança:

1. **Protocolos legados sem criptografia e sem controle de taxa (FTP e SMBv1)** oferecem feedback binário rápido (`230` vs `530`), reduzindo a barreira técnica para testes automatizados quando não há mitigação defensiva.
2. **Aplicações web modernas e serviços endurecidos** introduzem estados de sessão, redirecionamentos e proteções anti-CSRF que geram alto índice de ruído em ferramentas automatizadas tradicionais, exigindo interpretação crítica do analista.

---

## 10. Limitações

- Os logs em `logs/examples/` são **sintéticos e sanitizados** para permitir reprodutibilidade pública segura no GitHub sem expor artefatos reais de sessão.
- O analisador offline depende da preservação dos arquivos originais produzidos com `-O` (Medusa) e `-oN` (Nmap); execuções apenas em tela sem redirecionamento não geram trilha auditável.

---

## 11. Recomendações Defensivas

- **Tratar evidências como dados sensíveis:** mesmo em auditorias autorizadas (Blue/Purple Team), logs de testes de autenticação devem ser cifrados em repouso, retidos pelo tempo mínimo necessário e sanitizados antes do compartilhamento.
- **Integrar resultados ao ciclo de correção:** cada achado validado deve gerar um ticket de remediação com prioridade baseada no risco (ex.: desativar FTP em texto claro e SMBv1 como prioridade alta).
