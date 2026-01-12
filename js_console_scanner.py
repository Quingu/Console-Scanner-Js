import time
import requests
import re
import argparse
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.common.desired_capabilities import DesiredCapabilities
from colorama import Fore, Style, init

init(autoreset=True)

# Lista de palavras-chave para buscar dentro dos arquivos JS
KEYWORDS = ["api", "key", "token", "authorization", "secret", "password", "admin"]

def setup_driver():
    chrome_options = Options()
    chrome_options.add_argument("--headless") # Roda sem abrir janela
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-dev-shm-usage")
    chrome_options.add_argument("--ignore-certificate-errors")
    
    # Habilita captura de logs do console
    dc = DesiredCapabilities.CHROME
    dc['goog:loggingPrefs'] = {'browser': 'ALL'}
    
    # No Kali, o chromium-driver geralmente fica aqui. Se der erro, verifique o caminho.
    service = Service('/usr/bin/chromedriver')
    
    driver = webdriver.Chrome(service=service, options=chrome_options)
    return driver

def analyze_target(url, output_file):
    print(f"{Fore.CYAN}[*] Iniciando navegador e acessando: {url}")
    
    driver = setup_driver()
    driver.get(url)
    time.sleep(5) # Espera o site carregar scripts dinâmicos

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(f"--- RELATÓRIO DE ANÁLISE: {url} ---\n\n")

        # --- PARTE 1: ANALISAR CONSOLE (Erros em Vermelho) ---
        print(f"{Fore.YELLOW}[*] Verificando Console por erros...")
        logs = driver.get_log('browser')
        
        found_error = False
        f.write("[LOGS DO CONSOLE]\n")
        for entry in logs:
            if entry['level'] == 'SEVERE': # SEVERE = Erro vermelho
                msg = f"[!] ERRO CRÍTICO: {entry['message']}"
                print(f"{Fore.RED}{msg}")
                f.write(msg + "\n")
                found_error = True
        
        if not found_error:
            print(f"{Fore.GREEN}[+] Nenhum erro crítico no console.")
            f.write("Nenhum erro crítico encontrado.\n")
        
        f.write("\n" + "="*50 + "\n\n")

        # --- PARTE 2: ANALISAR ARQUIVOS JS (Aba Network simulada) ---
        print(f"{Fore.YELLOW}[*] Buscando arquivos JavaScript carregados...")
        
        # Encontra todas as tags <script src="...">
        scripts = driver.find_elements(By.TAG_NAME, "script")
        js_urls = set()
        
        for script in scripts:
            src = script.get_attribute("src")
            if src:
                js_urls.add(src)

        f.write("[ANÁLISE DE ARQUIVOS JAVASCRIPT]\n")
        print(f"{Fore.BLUE}[*] Encontrados {len(js_urls)} arquivos .js externos.")

        for js_link in js_urls:
            try:
                # Baixa o conteúdo do JS
                r = requests.get(js_link, timeout=5, verify=False)
                content = r.text
                
                # Se o arquivo for muito grande (>1MB), avisa
                size_kb = len(content) / 1024
                if size_kb > 500:
                    print(f"{Fore.MAGENTA}[!] Arquivo GRANDE ({size_kb:.2f} KB): {js_link}")
                    f.write(f"ALERT: Arquivo Grande ({size_kb:.2f} KB) -> {js_link}\n")

                # Busca por palavras chaves
                hits = []
                for word in KEYWORDS:
                    # Regex simples para achar a palavra
                    if re.search(r'\b' + re.escape(word) + r'\b', content, re.IGNORECASE):
                        hits.append(word)
                
                if hits:
                    msg = f"[+] SUSPEITO em {js_link}: Encontrado {hits}"
                    print(f"{Fore.GREEN}{msg}")
                    f.write(f"VULN POTENCIAL: {js_link} contém {hits}\n")
                    
                    # Tenta extrair contexto (ex: "http..." próximo da key)
                    # Procura URLs dentro do JS
                    urls_in_js = re.findall(r'https?://[^\s"\']+', content)
                    if urls_in_js:
                        f.write(f"    -> URLs citadas neste JS: {urls_in_js[:5]}...\n")

            except Exception as e:
                print(f"{Fore.RED}[!] Erro ao ler {js_link}")

    driver.quit()
    print(f"\n{Fore.CYAN}[*] Relatório salvo em: {output_file}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-u", "--url", required=True)
    parser.add_argument("-o", "--output", default="analise_js_console.txt")
    args = parser.parse_args()
    
    analyze_target(args.url, args.output)
