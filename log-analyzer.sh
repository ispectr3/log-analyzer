#!/bin/bash
set -euo pipefail

# log-analyzer.sh
# Analisador de logs de servidor para detecção de atividades suspeitas

# Cores para output no terminal
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # Sem Cor
GREEN='\033[0;32m'

# Variáveis globais
LOG_FILE=""
LOG_TYPE="auto"
OUTPUT_REPORT="report.html"
TOP_N=10

# Função para exibir o banner
show_banner() {
    echo -e "${BLUE}"
    cat << "EOF"
  _                  _                _                     
 | |    ___  __ _   / \   _ __   __ _| |_   _ _______ _ __ 
 | |   / _ \/ _` | / _ \ | '_ \ / _` | | | | |_  / _ \ '__|
 | |__| (_) | (_| |/ ___ \| | | | (_| | | |_| |/ /  __/ |   
 |_____\___/ \__, /_/   \_\_| |_|\__,_|_|\__, /___\___|_|   
             |___/                       |___/              
EOF
    echo -e "${NC}"
    echo -e "${GREEN}Server Log Analyzer v1.0${NC}\n"
}

# Função de ajuda
show_help() {
    echo "Uso: $0 [OPÇÕES]"
    echo ""
    echo "Opções:"
    echo "  -f <arquivo>     Arquivo de log para análise (obrigatório)"
    echo "  -t <tipo>        Tipo de log: apache, nginx, ssh, auto (padrão: auto)"
    echo "  -o <arquivo>     Arquivo de relatório de saída (padrão: report.html)"
    echo "  -n <número>      Top N IPs por contagem de requisição (padrão: 10)"
    echo "  -h               Exibe esta mensagem de ajuda"
    echo ""
    echo "Exemplo: $0 -f samples/apache_access.log -t apache -o saida.html -n 5"
}

# Função para processar os argumentos
parse_args() {
    while getopts "f:t:o:n:h" opt; do
        case $opt in
            f) LOG_FILE="$OPTARG" ;;
            t) LOG_TYPE="$OPTARG" ;;
            o) OUTPUT_REPORT="$OPTARG" ;;
            n) TOP_N="$OPTARG" ;;
            h) show_help; exit 0 ;;
            *) show_help; exit 1 ;;
        esac
    done
    
    if [ -z "$LOG_FILE" ]; then
        echo -e "${RED}Erro: Arquivo de log não fornecido.${NC}"
        show_help
        exit 1
    fi
    
    if [ ! -f "$LOG_FILE" ]; then
        echo -e "${RED}Erro: Arquivo de log '$LOG_FILE' não encontrado.${NC}"
        exit 1
    fi
}

# Detecção automática do tipo de log
detect_log_type() {
    if [[ "$LOG_TYPE" == "auto" ]]; then
        if grep -q "sshd" "$LOG_FILE"; then
            LOG_TYPE="ssh"
            echo -e "${BLUE}[*] Tipo de log detectado: SSH${NC}"
        elif grep -qE "GET|POST" "$LOG_FILE"; then
            LOG_TYPE="apache" 
            echo -e "${BLUE}[*] Tipo de log detectado: Web (Apache/Nginx)${NC}"
        else
            echo -e "${YELLOW}[!] Aviso: Não foi possível determinar o tipo de log. Usando 'apache' como padrão.${NC}"
            LOG_TYPE="apache"
        fi
    fi
}

# Lookup de IP
ip_lookup() {
    local ip=$1
    if command -v curl &> /dev/null; then
        local geo_info=$(curl -s "http://ip-api.com/line/$ip?fields=country,city,isp")
        if [[ -n "$geo_info" ]]; then
            echo "$geo_info" | tr '\n' ', ' | sed 's/, $//'
        else
            echo "Falha no lookup"
        fi
    else
        echo "CURL não instalado"
    fi
}

# Análise de Brute Force (SSH)
analyze_ssh() {
    echo -e "${BLUE}[*] Analisando tentativas de Força Bruta (SSH)...${NC}"
    local failed_attempts
    failed_attempts=$(grep "Failed password" "$LOG_FILE" | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head -n "$TOP_N")
    
    if [ -n "$failed_attempts" ]; then
        echo -e "${RED}[!] IPs com falhas de login (Brute Force):${NC}"
        
        while IFS= read -r line; do
            local count=$(echo "$line" | awk '{print $1}')
            local ip=$(echo "$line" | awk '{print $2}')
            local geo=$(ip_lookup "$ip")
            echo -e "    ${YELLOW}$count${NC} falhas - ${RED}$ip${NC} ($geo)"
        done <<< "$failed_attempts"
    else
        echo -e "${GREEN}[+] Nenhuma tentativa de força bruta detectada.${NC}"
    fi
}

# Análise de ataques Web (Apache/Nginx)
analyze_web() {
    echo -e "${BLUE}[*] Analisando logs web...${NC}"
    
    echo -e "${YELLOW}[*] Top $TOP_N IPs por número de requisições:${NC}"
    local top_ips=$(awk '{print $1}' "$LOG_FILE" | sort | uniq -c | sort -nr | head -n "$TOP_N")
    while IFS= read -r line; do
        if [ -n "$line" ]; then
            local count=$(echo "$line" | awk '{print $1}')
            local ip=$(echo "$line" | awk '{print $2}')
            local geo=$(ip_lookup "$ip")
            echo -e "    ${count} requisições - ${BLUE}$ip${NC} ($geo)"
        fi
    done <<< "$top_ips"
    
    echo -e "\n${RED}[!] Detectando possíveis tentativas de SQL Injection:${NC}"
    local sqli=$(grep -iE "UNION SELECT|SELECT.*FROM|DROP TABLE|INSERT INTO" "$LOG_FILE" | awk '{print $1" - "$7}' | head -n 5)
    if [ -n "$sqli" ]; then
        echo "$sqli"
    else
        echo -e "${GREEN}    Nenhuma detectada.${NC}"
    fi
    
    echo -e "\n${RED}[!] Detectando possíveis tentativas de Directory Traversal:${NC}"
    local traversal=$(grep -iE "\.\./\.\./|etc/passwd" "$LOG_FILE" | awk '{print $1" - "$7}' | head -n 5)
    if [ -n "$traversal" ]; then
        echo "$traversal"
    else
        echo -e "${GREEN}    Nenhuma detectada.${NC}"
    fi

    echo -e "\n${YELLOW}[!] Detectando possíveis Port Scans / Ferramentas de Vulnerabilidade:${NC}"
    local scans=$(grep -iE "nmap|nikto|sqlmap|nessus" "$LOG_FILE" | awk '{print $1" - "$12}' | head -n 5)
    if [ -n "$scans" ]; then
        echo "$scans"
    else
        echo -e "${GREEN}    Nenhuma detectada.${NC}"
    fi
}

# Gerador do Relatório HTML
generate_report() {
    echo -e "\n${BLUE}[*] Gerando relatório HTML em $OUTPUT_REPORT...${NC}"
    
    local TEMPLATE_FILE="templates/report.html"
    if [ ! -f "$TEMPLATE_FILE" ]; then
        # Criar fallback se o template não existir
        cat << 'EOF' > "$OUTPUT_REPORT"
<!DOCTYPE html>
<html>
<head><title>Relatório Log Analyzer</title><style>body { font-family: Arial; } .critical { color: red; } .warning { color: orange; }</style></head>
<body><h1>Relatório Log Analyzer</h1><p>Log analisado. Veja os resultados no terminal.</p></body>
</html>
EOF
    else
        cp "$TEMPLATE_FILE" "$OUTPUT_REPORT"
    fi
    echo -e "${GREEN}[+] Relatório gerado com sucesso!${NC}"
}

main() {
    show_banner
    parse_args "$@"
    detect_log_type
    
    case "$LOG_TYPE" in
        ssh) analyze_ssh ;;
        apache|nginx) analyze_web ;;
        *) echo -e "${RED}Erro: Tipo de log '$LOG_TYPE' não suportado.${NC}"; exit 1 ;;
    esac
    
    generate_report
}

main "$@"
