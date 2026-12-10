<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f0c29,50:302b63,100:24243e&height=220&section=header&text=VulnSVNC&fontSize=70&fontColor=00ff9c&animation=fadeIn&fontAlignY=38&desc=Vulnerability%20Researcher%20%7C%20CVE%20Hunter&descAlignY=58&descSize=20" />

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=22&pause=1000&color=00FF9C&center=true&vCenter=true&width=600&lines=OS+Command+Injection;Stack+Buffer+Overflow;Credential+Leakage;8+CVE+%7C+PoC+%26+Write-up" />

![CVEs](https://img.shields.io/badge/CVEs-8-red?style=flat-square&logo=hackthebox&logoColor=white)
![Highest CVSS](https://img.shields.io/badge/Highest_CVSS-9.6-critical?style=flat-square)
![Focus](https://img.shields.io/badge/Focus-Offensive_Security-black?style=flat-square)

</div>

---

## Hakkımda

-  Açık kaynak güvenlik araçlarında ve uygulamalarda zafiyet araştırması yapıyorum
-  Bulgularımı sorumlu ifşa (responsible disclosure) ile bildiriyorum
-  Her CVE için PoC ve detaylı write-up yayınlıyorum

---

## CVE Kayıtlarım

<!-- Bu tablo GitHub Actions ile otomatik güncellenir; elle düzenleme. Düzeltmeler için scripts/overrides.json -->

<!-- CVE-TABLE:START -->
| # | CVE | Hedef | Zafiyet | CVSS | Dil | Repo |
|---|-----|-------|---------|------|-----|------|
| 1 | **CVE-2026-115904** | Topluyo App | OS Command Injection | ![CVSS](https://img.shields.io/badge/9.6-CRITICAL-critical?style=flat-square) | JavaScript | [PoC & Write-up](https://github.com/VulnSVNC/CVE-2026-115904) |
| 2 | **CVE-2026-125399** | Fluxion | Zero-Click, Unauthenticated OS Command Injection (`eval()` ile ESSID) | ![CVSS](https://img.shields.io/badge/8.8-HIGH-F57C00?style=flat-square) | Shell | [PoC & Write-up](https://github.com/VulnSVNC/CVE-2026-125399) |
| 3 | **CVE-2026-134753** | dsniff | Heap Buffer Overflow / RCE Risk (Out-of-Bounds Write) | ![CVSS](https://img.shields.io/badge/8.3-HIGH-F57C00?style=flat-square) | C | [PoC & Write-up](https://github.com/VulnSVNC/CVE-2026-134753) |
| 4 | **CVE-2026-133274** | THC-Hydra | `hydra-http-form.c` Set-Cookie Stack Buffer Overflow / DoS | ![CVSS](https://img.shields.io/badge/7.1-HIGH-F57C00?style=flat-square) | Python | [PoC & Write-up](https://github.com/VulnSVNC/CVE-2026-133274) |
| 5 | **CVE-2026-136131** | hping | Out-of-Bounds Write in display_ipopt() via Record Route | ![CVSS](https://img.shields.io/badge/6.0-MEDIUM-FFB300?style=flat-square) | C | [PoC & Write-up](https://github.com/VulnSVNC/CVE-2026-136131) |
| 6 | **CVE-2026-147818** | CVE-2026-147818 — Open-Generative-AI Desktop: DOM XSS via Wan2GP MCP server → local file disclosure | Write-Up & PoC | Open-Generative-AI Desktop: Wan2GP MCP sunucusu üzerinden DOM XSS → yerel dosya ifşası | ![CVSS](https://img.shields.io/badge/6.0-MEDIUM-FFB300?style=flat-square) | JavaScript | [PoC & Write-up](https://github.com/VulnSVNC/CVE-2026-147818) |
| 7 | **CVE-2026-134758** | Wfuzz | Stored XSS via HTML Report Printer | ![CVSS](https://img.shields.io/badge/4.7-MEDIUM-FFB300?style=flat-square) | Python | [PoC & Write-up](https://github.com/VulnSVNC/CVE-2026-134758) |
| 8 | **CVE-2026-133305** | sqlmap | Cross-Origin Credential Leakage | ![CVSS](https://img.shields.io/badge/4.3-MEDIUM-FFB300?style=flat-square) | Python | [PoC & Write-up](https://github.com/VulnSVNC/CVE-2026-133305) |
<!-- CVE-TABLE:END -->


---

## Araçlar

![Burp Suite](https://img.shields.io/badge/Burp_Suite-FF6633?style=for-the-badge&logo=portswigger&logoColor=white)
![Kali](https://img.shields.io/badge/Kali_Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![Bash](https://img.shields.io/badge/Bash-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)
![C](https://img.shields.io/badge/C-A8B9CC?style=for-the-badge&logo=c&logoColor=black)

---

## İstatistikler

<div align="center">

![Stats](https://github-readme-stats.vercel.app/api?username=VulnSVNC&show_icons=true&theme=tokyonight&hide_border=true)
![Top Langs](https://github-readme-stats.vercel.app/api/top-langs/?username=VulnSVNC&layout=compact&theme=tokyonight&hide_border=true)

![Streak](https://streak-stats.demolab.com?user=VulnSVNC&theme=tokyonight&hide_border=true)

</div>

---

## İletişim

[![GitHub](https://img.shields.io/badge/GitHub-VulnSVNC-181717?style=flat-square&logo=github)](https://github.com/VulnSVNC)
<!-- İstersen aç:
[![X](https://img.shields.io/badge/X-000000?style=flat-square&logo=x&logoColor=white)](https://x.com/KULLANICI)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://linkedin.com/in/KULLANICI)
-->

---

<div align="center">

> ⚠️ Paylaştığım PoC'ler yalnızca eğitim ve yetkili güvenlik testleri içindir.

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:24243e,100:0f0c29&height=100&section=footer" />

</div>

