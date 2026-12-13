# Relatório Consolidado e Sanitizado de Logs do Laboratório

- **Gerado em (UTC):** `2026-12-12 19:00:55 UTC`
- **Modo de operação:** Análise 100% offline (somente leitura de arquivos locais)
- **Política de sanitização:** Ativa (senhas, cookies e tokens substituídos por `[REDACTED]`)
- **Regra de validação:** Nenhum achado automatizado é declarado válido sem evidência independente.

## 1. Resumo Executivo

| Métrica | Quantidade |
| :--- | :---: |
| Arquivos processados | 5 |
| Total de linhas analisadas | 77 |
| Linhas com mascaramento aplicado | 0 |
| Eventos `[SUCCESS]` do Medusa (pendentes/suspeitos) | 5 |
| Serviços mapeados (Nmap) | 6 |
| Relatórios SMB (Enum4linux) | 1 |
| Erros e alertas de execução | 3 |
| Alertas de possível falso positivo/negativo | 3 |

## 2. Arquivos Analisados

| Arquivo | Tipo Detectado | Linhas |
| :--- | :--- | :---: |
| `enum4linux_lab_sample.txt` | `enum4linux` | 43 |
| `medusa_ftp_sample.log` | `medusa` | 4 |
| `medusa_http_dvwa_sample.log` | `medusa` | 6 |
| `medusa_smb_spray_sample.log` | `medusa` | 4 |
| `nmap_lab_sample.txt` | `nmap` | 20 |

## 3. Serviços Identificados (Nmap)

| Arquivo | Host (Confirmar Escopo) | Porta | Estado | Serviço | Versão |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `nmap_lab_sample.txt` | `192.168.56.101` | `21/tcp` | `open` | `ftp` | vsftpd 2.3.4 |
| `nmap_lab_sample.txt` | `192.168.56.101` | `22/tcp` | `open` | `ssh` | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| `nmap_lab_sample.txt` | `192.168.56.101` | `80/tcp` | `open` | `http` | Apache httpd 2.2.8 ((Ubuntu) DAV/2) |
| `nmap_lab_sample.txt` | `192.168.56.101` | `139/tcp` | `open` | `netbios-ssn` | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| `nmap_lab_sample.txt` | `192.168.56.101` | `445/tcp` | `open` | `netbios-ssn` | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| `nmap_lab_sample.txt` | `192.168.56.104` | `80/tcp` | `open` | `http` | Apache httpd 2.4.52 ((Ubuntu)) |

## 4. Enumeração SMB (Enum4linux)

### Arquivo: `enum4linux_lab_sample.txt` (Alvo: `192.168.56.101`)

- **Workgroup/Domínio:** `WORKGROUP`
- **Sessão nula detectada:** `Sim`
- **Usuários listados (3):** `lab_smb_user`, `lab_ftp_user`, `lab_audit_svc`
- **Compartilhamentos (3):** `print$ (Disk)`, `tmp (Disk)`, `IPC$ (IPC)`
- **Notas de política de senhas:**
  - `[+] Minimum password length: 5`
  - `[+] Account Lockout Threshold: None`
  - `[+] Lockout Duration: 30`


## 5. Achados do Medusa (Sanitizados e Sujeitos à Validação Independente)

| Arquivo | Linha | Módulo | Host | Usuário | Senha | Status no Log | Classificação | Observação |
| :--- | :---: | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `medusa_ftp_sample.log` | 4 | `ftp` | `192.168.56.101` | `lab_ftp_user` | `[REDACTED]` | `SUCCESS` | **PENDENTE_VALIDACAO_INDEPENDENTE** | Confirmar manualmente via cliente nativo antes de considerar válido. |
| `medusa_http_dvwa_sample.log` | 4 | `web-form` | `192.168.56.104` | `lab_web_user` | `[REDACTED]` | `SUCCESS` | **SUSPEITA_FALSO_POSITIVO** | 2 ocorrências positivas para o mesmo usuário; revisar critério de falha do módulo e validar manualmente. |
| `medusa_http_dvwa_sample.log` | 5 | `web-form` | `192.168.56.104` | `lab_web_user` | `[REDACTED]` | `SUCCESS` | **SUSPEITA_FALSO_POSITIVO** | 2 ocorrências positivas para o mesmo usuário; revisar critério de falha do módulo e validar manualmente. |
| `medusa_smb_spray_sample.log` | 3 | `smbnt` | `192.168.56.101` | `lab_guest_check` | `[REDACTED]` | `SUCCESS (Local Account / Possible Guest Mapping)` | **SUSPEITA_FALSO_POSITIVO** | Indicador de sessão guest/anônima ou retorno ambíguo no log; validar contexto real no cliente nativo. |
| `medusa_smb_spray_sample.log` | 4 | `smbnt` | `192.168.56.101` | `lab_smb_user` | `[REDACTED]` | `SUCCESS` | **PENDENTE_VALIDACAO_INDEPENDENTE** | Confirmar manualmente via cliente nativo antes de considerar válido. |

## 6. Alertas de Falsos Positivos e Anomalias

- **Alerta:** Múltiplos retornos positivos (2x) para o mesmo usuário 'lab_web_user' no host 192.168.56.104 (módulo 'web-form'): forte indício de falso positivo (ex.: HTTP 200 sem DENY-SIGNAL adequado ou mapeamento guest).
- **Alerta:** Achado em 192.168.56.101 (módulo 'smbnt', usuário 'lab_guest_check') contém indicador de risco de falso positivo: 'SUCCESS (Local Account / Possible Guest Mapping)'.
- **Alerta:** Detectados 2 erro(s) de conexão/limite de taxa nos logs; pode haver falsos negativos por excesso de threads (-t) ou bloqueio defensivo.

## 7. Erros e Avisos Registrados nos Logs

Distribuição: `medusa/ERROR`: 2, `medusa/WARNING`: 1

| Arquivo | Linha | Ferramenta | Severidade | Mensagem Sanitizada |
| :--- | :---: | :--- | :--- | :--- |
| `medusa_ftp_sample.log` | 3 | `medusa` | `ERROR` | [ftp.mod] Connection reset by peer on 192.168.56.101 (verificar limite de threads -t) |
| `medusa_http_dvwa_sample.log` | 3 | `medusa` | `WARNING` | [web-form.mod] HTTP 200 OK sem correspondência de DENY-SIGNAL; verificar redirecionamento ou PHPSESSID=[REDACTED] |
| `medusa_http_dvwa_sample.log` | 6 | `medusa` | `ERROR` | [web-form.mod] Request timeout ao validar user_token=[REDACTED] no nível High do DVWA |
