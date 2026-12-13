# 02 — Reconhecimento de Serviços no Laboratório

> [!IMPORTANT]
> Os endereços IP abaixo (`192.168.56.101`, `192.168.56.104` e `192.168.56.105`) são **registros históricos do laboratório** no Oracle VirtualBox (*Host-Only*) e devem ser confirmados localmente antes de qualquer nova verificação.

---

## 1. Objetivo

Identificar os hosts ativos na sub-rede isolada do laboratório, mapear portas TCP abertas, versões de serviços de autenticação (FTP, HTTP e SMB) e enumerar metadados públicos de rede no Metasploitable 2 e no Ubuntu com DVWA, estabelecendo uma linha de base técnica precisa antes das auditorias de autenticação.

---

## 2. Ferramentas

- **Nmap:** descoberta de hosts ativos, varredura de portas e identificação de serviços/versões.
- **Enum4linux:** enumeração de informações NetBIOS/SMB em ambientes Samba/Windows.
- **Utilitários nativos Linux (`ip`, `ping`):** confirmação prévia de endereçamento e escopo na interface `vboxnet0`.

---

## 3. Pré-requisitos

1. Confirmar que todas as máquinas virtuais estão conectadas exclusivamente à rede *Host-Only* (`192.168.56.0/24`) no Oracle VirtualBox.
2. Confirmar o endereço IP atual de cada VM diretamente em seu console local (`ip -br addr show`).
3. Criar a pasta local `logs/raw/` (ignorada pelo Git) para salvar as saídas brutas da sessão.
4. Garantir que nenhum endereço fora do escopo autorizado (`192.168.56.0/24`) seja incluído nos comandos.

---

## 4. Procedimento

1. **Validação da interface local:** confirmar no Kali Linux o IP atribuído à interface *Host-Only* e a tabela de roteamento.
2. **Descoberta de hosts no segmento:** verificar quais sistemas estão ativos dentro de `192.168.56.0/24`.
3. **Mapeamento de portas e versões nos alvos confirmados:** coletar banners dos serviços relevantes (`21/tcp` FTP, `80/tcp` HTTP, `139/tcp` e `445/tcp` SMB) salvando a saída em arquivo texto.
4. **Enumeração SMB controlada no Metasploitable 2:** consultar políticas básicas de senha, compartilhamentos expostos e contas visíveis via sessão nula (*null session*) no Samba do laboratório.
5. **Revisão e organização:** registrar apenas os serviços necessários para o estudo das atividades seguintes, sem executar scripts intrusivos ou destrutivos.

---

## 5. Comandos Documentados

> [!NOTE]
> Os comandos abaixo são **apenas documentados para estudo e execução manual** em laboratório autorizado após confirmação do escopo.

```bash
# 1. Confirmar interface e rotas no Kali Linux
ip -br addr show
ip route show

# 2. Descoberta de hosts na sub-rede isolada Host-Only
nmap -sn 192.168.56.0/24 -oN logs/raw/nmap_discovery.txt

# 3. Identificação de portas e versões focada nos serviços estudados (Metasploitable 2)
nmap -sV -sC -p 21,22,80,139,445 192.168.56.101 -oN logs/raw/nmap_metasploitable2.txt

# 4. Identificação de serviço web no Ubuntu com DVWA
nmap -sV -p 80,443 192.168.56.104 -oN logs/raw/nmap_ubuntu_dvwa.txt

# 5. Enumeração SMB/NetBIOS no Metasploitable 2
enum4linux -a 192.168.56.101 | tee logs/raw/enum4linux_metasploitable2.txt
```

---

## 6. Explicação dos Parâmetros

### Nmap
| Parâmetro | Função Técnica |
| :--- | :--- |
| `-sn` | *Ping scan* (descoberta de hosts ativos sem varredura de portas). |
| `-sV` | Detecção de versão de serviço (*service/version probing*) por análise de banners e respostas de protocolo. |
| `-sC` | Executa o conjunto padrão de scripts NSE classificados como seguros (`default`), útil para coletar títulos HTTP, status de FTP anônimo e metadados SMB. |
| `-p 21,22,80,139,445` | Restringe a varredura apenas às portas relevantes ao escopo educacional, reduzindo ruído e tempo de execução. |
| `-oN <arquivo>` | Salva a saída em formato texto legível (*Normal Output*) para posterior análise offline pelo `scripts/log_analyzer.py`. |

### Enum4linux
| Parâmetro | Função Técnica |
| :--- | :--- |
| `-a` | Agrupa consultas de enumeração simples (lista de usuários `-U`, compartilhamentos `-S`, grupos `-G`, política de senhas `-P`, informações de SO `-o` e consultas `nmblookup`). |
| `\| tee <arquivo>` | Exibe o resultado no terminal enquanto grava uma cópia local em `logs/raw/` para revisão offline. |

---

## 7. Resultado Observado

Em um cenário padrão do laboratório virtualizado (representado nos logs sintéticos em `logs/examples/nmap_lab_sample.txt` e `logs/examples/enum4linux_lab_sample.txt`), o reconhecimento identifica:

- **Metasploitable 2 (`192.168.56.101` — registro histórico):**
  - `21/tcp` aberta: serviço FTP (`vsftpd`), permitindo análise do fluxo de autenticação em texto claro.
  - `139/tcp` e `445/tcp` abertas: serviço Samba (SMBv1/NetBIOS), aceitando enumeração via sessão nula (*null session*) no ambiente de laboratório.
  - `enum4linux` retorna o nome do grupo de trabalho, informações de versão do Samba, lista de contas locais de laboratório e indicadores da política de senhas (sem bloqueio rigoroso configurado por padrão).
- **Ubuntu com DVWA (`192.168.56.104` — registro histórico):**
  - `80/tcp` aberta: servidor HTTP Apache servindo a aplicação DVWA localmente na rede *Host-Only*.

---

## 8. Evidências

Os exemplos sanitizados que ilustram o formato real das saídas coletadas nesta etapa estão versionados em:

- [logs/examples/nmap_lab_sample.txt](../logs/examples/nmap_lab_sample.txt)
- [logs/examples/enum4linux_lab_sample.txt](../logs/examples/enum4linux_lab_sample.txt)

Trecho ilustrativo (formato sanitizado de reconhecimento):

```text
Nmap scan report for 192.168.56.101
Host is up (0.00085s latency).
PORT    STATE SERVICE     VERSION
21/tcp  open  ftp         vsftpd 2.3.4
139/tcp open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
445/tcp open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
```

> **Conformidade:** nenhuma credencial real, token de sessão ou cookie é coletado ou armazenado nesta fase.

---

## 9. Análise Técnica

1. **Importância da identificação de versão (`-sV`):** conhecer exatamente o daemon e a versão (ex.: `vsftpd`, Samba legado, Apache/PHP) evita escolhas incorretas de módulo no Medusa e antecipa comportamentos como limites de conexões paralelas ou suporte a SMBv1.
2. **Impacto de sessões nulas no SMB:** quando um servidor Samba antigo permite consultas anônimas via IPC$, um auditor consegue listar nomes de usuários e políticas de senha sem autenticação prévia — informação que alimenta cenários de *password spraying* se não for mitigada.
3. **Verificação de superfície mínima:** limitar o reconhecimento às portas de estudo reduz alertas desnecessários e mantém o escopo focado nos protocolos avaliados no desafio.

---

## 10. Limitações

- **Dependência de DHCP do VirtualBox:** caso as VMs sejam reiniciadas sem reserva de IP, os endereços históricos podem mudar, invalidando comandos copiados sem verificação prévia.
- **Ruído de scripts `-sC`:** embora classificados como padrão, scripts NSE enviam sondagens adicionais; em ambientes de produção reais (fora deste laboratório), cada script precisa ser aprovado no escopo.
- **Falsos negativos em enumeração SMB:** servidores Linux/Windows modernos com `restrict anonymous` habilitado e SMBv1 desativado bloqueiam a maior parte das consultas do `enum4linux`, exigindo autenticação prévia ou outros métodos autorizados.

---

## 11. Recomendações Defensivas

1. **Redução da superfície de ataque:** desativar serviços desnecessários (como FTP em texto claro e SMB legado) e restringir acesso por firewall baseado em host (`ufw`/`nftables`) apenas a sub-redes administrativas confiáveis.
2. **Desabilitar sessões nulas e SMBv1:** no Samba (`smb.conf`), configurar `server min protocol = SMB2_10` (ou superior), `restrict anonymous = 2` e desabilitar mapeamento anônimo/guest em compartilhamentos sensíveis.
3. **Minimização de banners:** ocultar versões detalhadas de servidores web (`ServerTokens Prod`, `ServerSignature Off` no Apache) e banners de FTP/SSH sempre que viável, sem substituir a correção de vulnerabilidades por *security through obscurity*.
4. **Detecção de varreduras:** monitorar logs de firewall e utilizar sensores IDS/IPS (como Suricata ou Zeek) para alertar sobre varreduras horizontais ou consultas repetitivas em portas `21`, `139` e `445`.
