# 01 — Arquitetura do Laboratório Virtual

Este documento descreve a topologia de rede, o inventário de máquinas virtuais, os requisitos de isolamento no Oracle VirtualBox e o protocolo obrigatório de confirmação de escopo antes de qualquer atividade prática.

---

## 1. Objetivo

Estabelecer um ambiente virtual **isolado, reproduzível e seguro** no Oracle VirtualBox para estudar mecanismos de autenticação em protocolos de rede (FTP, HTTP/Web e SMB), analisar o comportamento do **Medusa 2.3** e avaliar controles defensivos sem qualquer risco de exposição à rede externa.

---

## 2. Inventário de Máquinas Virtuais (Registros Históricos)

> [!WARNING]
> Os endereços IP listados abaixo representam **registros históricos de uma execução anterior do laboratório**. Como adaptadores *Host-Only* do VirtualBox podem atribuir endereços dinamicamente via DHCP interno, **é obrigatório confirmar os IPs ativos em cada VM antes de executar novos testes**.

| Host / VM | Papel no Laboratório | Sistema Operacional | IP Histórico (Confirmar) | Serviços / Ferramentas Principais | Isolamento Obrigatório |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Kali Linux** | Estação de auditoria e análise | Kali Linux | `192.168.56.105` | Medusa 2.3, Nmap, Enum4linux, `smbclient`, cliente `ftp`, Python 3 | Rede *Host-Only* (`vboxnet0`) |
| **Metasploitable 2** | Alvo educacional (FTP e SMB) | Ubuntu 8.04 (imagem vulnerável) | `192.168.56.101` | `vsftpd` (TCP 21), Samba/SMB (TCP 139/445), NetBIOS | **Exclusivamente** *Host-Only* |
| **Ubuntu + DVWA** | Alvo educacional Web (HTTP) | Ubuntu Server/Desktop + Apache/PHP/MySQL | `192.168.56.104` | DVWA (HTTP TCP 80), formulário de login e controle de sessão | **Exclusivamente** *Host-Only* |

---

## 3. Modelo de Rede e Isolamento no Oracle VirtualBox

Para impedir que máquinas propositalmente vulneráveis (Metasploitable 2 e Ubuntu com DVWA) fiquem acessíveis a partir da rede local física ou da internet, o laboratório utiliza uma rede **Host-Only** (`vboxnet0`, sub-rede `192.168.56.0/24`).

### Regras de Configuração de Rede

1. **Alvos vulneráveis (`Metasploitable 2` e `Ubuntu + DVWA`):**
   - Configurar **apenas 1 adaptador de rede** em modo **Host-Only Adapter** (`vboxnet0`).
   - **Nunca** utilizar modo *Bridged Adapter* (evita expor o DVWA ou o Metasploitable 2 na rede Wi-Fi/LAN doméstica ou corporativa).
   - **Nunca** configurar *Port Forwarding* a partir de `0.0.0.0` em modo NAT para portas das VMs vulneráveis.
2. **Estação de auditoria (`Kali Linux`):**
   - Adaptador 1 em modo **Host-Only Adapter** (`vboxnet0`) para comunicação restrita com o segmento `192.168.56.0/24`.
   - Caso seja necessária atualização de pacotes (`apt`), habilitar temporariamente um segundo adaptador NAT apenas durante a manutenção, desativando-o durante as simulações para garantir isolamento estrito do tráfego.
3. **Snapshots de Recuperação:**
   - Criar um *snapshot* limpo (`estado-inicial-limpo`) em cada VM antes de iniciar os testes, permitindo reverter configurações, logs ou bloqueios de conta de forma rápida e não destrutiva.

---

## 4. Checklist de Verificação Prévia de Escopo

Antes de realizar qualquer varredura ou teste de autenticação, execute manualmente o checklist abaixo no laboratório:

- [ ] Todas as VMs alvo estão conectadas exclusivamente à rede *Host-Only* (`192.168.56.0/24`).
- [ ] O DVWA não possui rotas externas nem encaminhamento de portas no host físico.
- [ ] Os IPs atuais de cada VM foram confirmados localmente no console de cada sistema.
- [ ] A versão das ferramentas no Kali Linux foi verificada (`medusa -V`, `nmap --version`, `python3 --version`).
- [ ] O diretório local de trabalho para logs brutos (`logs/raw/`) existe e está protegido pelo `.gitignore`.

### Comandos Documentados para Verificação de Ambiente

> [!NOTE]
> Os comandos a seguir são apenas de **verificação local e leitura**, documentados para referência manual do operador no laboratório.

```bash
# 1. Confirmar endereço IP e rotas na máquina Kali Linux (e repetir nos consoles das VMs alvo)
ip -br addr show
ip route show

# 2. Verificar conectividade básica apenas dentro da sub-rede Host-Only
ping -c 2 192.168.56.101
ping -c 2 192.168.56.104

# 3. Confirmar versões das ferramentas instaladas no Kali Linux
medusa -V
nmap --version
smbclient --version
python3 --version
```

---

## 5. Visão Visual da Arquitetura

Os diagramas completos da topologia de rede, metodologia de auditoria, pipeline offline de logs e camadas defensivas estão disponíveis em:

- [diagrams/arquitetura-laboratorio.md](../diagrams/arquitetura-laboratorio.md)
