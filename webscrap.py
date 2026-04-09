#!/usr/bin/env python
# coding: utf-8

# In[ ]:


# =============================================================================
#  THE DEFINITIVE, MULTIPROCESSING SCRAPER v2.6 (FINAL & HARDENED)
# =============================================================================
#  This version is structurally corrected to work reliably with multiprocessing.
#  - All helper functions are defined BEFORE the main worker function.
#  - Uses a robust "wait for body" logic for maximum scraping consistency.
#  - Includes all features: PDF limiting, vulnerability links, and parallel execution.
# =============================================================================

import csv
import re
import time
import requests
import json
import os
import argparse
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
from selenium import webdriver
from selenium.webdriver.chrome.service import Service as ChromeService
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import WebDriverException, TimeoutException
import openpyxl
import fitz  # PyMuPDF
from multiprocessing import Pool, cpu_count

# --- Configuration ---
OLLAMA_MODEL = 'mistral'
OLLAMA_API_URL = "http://localhost:11434/api/generate"
PDF_PROCESSING_LIMIT = 3 # Skip pages with more than this many PDFs

# =============================================================================
#  SECTION 1: CORE HELPER FUNCTIONS (MUST BE DEFINED FIRST)
# =============================================================================

def find_emails_advanced_regex(text):
    """Tier 1 Engine: Finds emails using fast, advanced regex."""
    if not text: return set()
    text = text.lower()
    text = re.sub(r'\s*\[\s*(at|@)\s*\]\s*', '@', text, flags=re.IGNORECASE)
    text = re.sub(r'\s*\[\s*(dot|\.)\s*\]\s*', '.', text, flags=re.IGNORECASE)
    email_pattern = r'[\w\.\-]+@[\w\.\-]+\.[\w\.\-]+'
    return set(re.findall(email_pattern, text))

def get_llm_json_response(prompt, timeout=120):
    """General purpose LLM communication function with deterministic settings."""
    try:
        payload = {"model": OLLAMA_MODEL, "prompt": prompt, "stream": False, "format": "json", "options": {"temperature": 0.0}}
        response = requests.post(OLLAMA_API_URL, json=payload, timeout=timeout)
        response.raise_for_status()
        return json.loads(response.json().get('response', '[]').strip())
    except (requests.RequestException, json.JSONDecodeError, Exception):
        # Silently fail in worker to prevent crashing the pool
        return None

def process_page_with_retry(driver, page_url, retries=2):
    """Robustly loads a page, waiting for the BODY tag for maximum consistency."""
    for attempt in range(retries):
        try:
            driver.get(page_url)
            # This is the most reliable wait condition. Every valid page has a body.
            WebDriverWait(driver, 15).until(EC.presence_of_element_located((By.TAG_NAME, "body")))
            return BeautifulSoup(driver.page_source, 'html.parser')
        except (TimeoutException, WebDriverException):
            continue
    return None

# =============================================================================
#  SECTION 2: THE MAIN WORKER FUNCTION (HEART OF THE SCRIPT)
# =============================================================================

def worker(domain):
    """This function is executed by each parallel process."""
    worker_id = os.getpid()
    print(f"[Worker {worker_id}] Starting domain: {domain}")
    driver = None
    try:
        options = webdriver.ChromeOptions(); options.add_argument("--headless"); options.add_argument("--disable-gpu"); options.add_argument("--log-level=3")
        options.add_argument("user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/108.0.0.0 Safari/537.36")
        driver = webdriver.Chrome(service=ChromeService(), options=options)
        
        base_url = f"https://{domain}"
        pages_to_scan = {base_url, f"{base_url}/contact", f"{base_url}/privacy", f"{base_url}/legal", f"{base_url}/security", f"{base_url}/grievance"}
        found_emails = set(); contact_form = "No"; vuln_link = "No"; all_html_text = ""

        for page_url in pages_to_scan:
            soup = process_page_with_retry(driver, page_url)
            if not soup:
                print(f"  -> [Worker {worker_id}] Failed to load page: {page_url}")
                continue

            page_text = soup.get_text(" ", strip=True)
            if page_text:
                all_html_text += page_text + "\n\n"
                # This call will now work because the function is defined above.
                found_emails.update(find_emails_advanced_regex(page_text))
            
            if contact_form == "No" and soup.find('form'): contact_form = "Yes"
            if vuln_link == "No":
                for link in soup.find_all('a', href=True):
                    if any(kw in link.get_text(" ", strip=True).lower() or kw in link.get('href', '').lower() for kw in ["vulnerability", "security", "disclosure", "bug-bounty"]):
                        vuln_link = urljoin(page_url, link['href']); break
            
            pdf_links = [urljoin(page_url, link['href']) for link in soup.find_all('a', href=True) if (link.get('href', '') or '').lower().endswith('.pdf')]
            if len(pdf_links) > PDF_PROCESSING_LIMIT:
                print(f"  -> [Worker {worker_id}] Skipping PDFs on {page_url} (found {len(pdf_links)} > limit)")
                continue
            
            for pdf_url in pdf_links:
                try:
                    pdf_content = requests.get(pdf_url, timeout=30).content
                    with fitz.open(stream=pdf_content, filetype="pdf") as doc:
                        pdf_text = "".join(page.get_text() for page in doc)
                    pdf_emails = get_llm_json_response("Analyze this PDF text. Find all email addresses. Return a JSON array of strings.\n\n" + pdf_text[:4000])
                    if pdf_emails and isinstance(pdf_emails, list): found_emails.update(pdf_emails)
                except Exception: continue

        if not found_emails and all_html_text:
            print(f"  -> [Worker {worker_id}] Escalating to LLM for {domain}...")
            llm_emails = get_llm_json_response("Analyze this website text. Find all email addresses. Return a JSON array of strings.\n\n" + all_html_text[:4000])
            if llm_emails and isinstance(llm_emails, list): found_emails.update(llm_emails)
        
        if found_emails:
            return {"status": "success", "domain": domain, "emails": list(found_emails), "form": contact_form, "vuln_link": vuln_link}
        else:
            return {"status": "failure", "domain": domain}

    except Exception as e:
        print(f"[ERROR in worker {worker_id} for domain {domain}]: {e}")
        return {"status": "failure", "domain": domain}
    finally:
        if driver:
            driver.quit()

# =============================================================================
#  SECTION 3: MAIN ORCHESTRATOR
# =============================================================================

def main(args):
    """Drives the entire multiprocessing workflow."""
    SUCCESS_OUTPUT_CSV = 'found_emails_final.csv'
    FAILED_OUTPUT_XLSX = 'unsuccessful_domains_final.xlsx'

    if not os.path.exists(SUCCESS_OUTPUT_CSV):
        with open(SUCCESS_OUTPUT_CSV, 'w', newline='', encoding='utf-8') as f:
            csv.writer(f).writerow(['Domain', 'Relevant Emails', 'Contact Form Found', 'Vulnerability Reporting Page/Link'])
    if not os.path.exists(FAILED_OUTPUT_XLSX):
        wb = openpyxl.Workbook(); ws = wb.active; ws.title = "Unsuccessful Domains"
        ws.append(['Domain Where No Emails Were Found']); wb.save(FAILED_OUTPUT_XLSX)

    try:
        with open(args.input, 'r', newline='', encoding='utf-8') as infile:
            reader = csv.reader(infile)
            next(reader)
            domains_to_process = [row[0].strip().replace('https://', '').replace('http://', '').split('/')[0] for row in reader if row and row[0].strip()]
    except FileNotFoundError:
        print(f"[FATAL] The input file '{args.input}' was not found.")
        return

    print(f"Found {len(domains_to_process)} domains to process with {args.workers} workers.")
    
    with Pool(processes=args.workers) as pool:
        results = pool.map(worker, domains_to_process)

    print("\nAll workers finished. Consolidating and writing results...")
    success_count = 0; failure_count = 0
    for result in results:
        if result and result["status"] == "success":
            success_count += 1
            with open(SUCCESS_OUTPUT_CSV, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                emails_string = "\n".join(sorted(result["emails"]))
                writer.writerow([result['domain'], emails_string, result['form'], result['vuln_link']])
        elif result and result["status"] == "failure":
            failure_count += 1
            wb = openpyxl.load_workbook(FAILED_OUTPUT_XLSX)
            wb.active.append([result['domain']]); wb.save(FAILED_OUTPUT_XLSX)

    print(f"Processing complete. Success: {success_count}, Failures: {failure_count}.")

if __name__ == '__main__':
    default_workers = max(1, cpu_count() - 1)
    parser = argparse.ArgumentParser(description="A powerful, multiprocessing script to find relevant emails on websites.")
    parser.add_argument("--input", type=str, required=True, help="Path to the input CSV file containing website domains.")
    parser.add_argument("--workers", type=int, default=default_workers, help=f"Number of parallel processes to run (default: {default_workers}).")
    
    args = parser.parse_args()
    main(args)

