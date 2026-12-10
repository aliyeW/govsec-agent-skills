# UN EGDI, WCAG 2.1 AA, Technical SEO & Performance

Security controls must never break citizen usability or accessibility.

## 1. UN E-Government Development Index (EGDI) Alignment
- Organize navigation around citizen tasks and e-services rather than internal agency org charts; include working site-wide search and breadcrumbs.
- Every e-service page should clearly list eligibility, required documents, processing SLA, fee (or Free), legal basis, and a direct link to the Online Application module.
- Provide consistent multilingual switching (`<html lang="az">`, `en`, etc.), accessible open-data/statistics sections, privacy notice, and appeal/contact channels.
- Ensure 100% mobile usability (360px–430px viewports) with zero horizontal scroll.

## 2. WCAG 2.1 Level AA (POUR)
- **Perceivable:** Meaningful `alt` text (`alt=""` for decorative visuals); text contrast >= 4.5:1 (3:1 for large text and UI controls); never signal errors by color alone; 200% zoom without overlap; captions/transcripts for media.
- **Operable:** Full keyboard navigation with zero traps; visible `:focus-visible` ring; "Skip to main content" link; >= 44x44px mobile touch targets; warn and allow extension before session timeout (WCAG 2.2.1).
- **Understandable:** Valid `lang` attribute; sequential headings (`h1` -> `h2` -> `h3`); explicit `<label for="...">` bindings; inline errors linked via `aria-describedby`.
- **Robust:** Native semantic HTML5 landmarks (`header`, `nav`, `main`, `footer`, `button`) tested against NVDA, JAWS, and VoiceOver.

## 3. Security-Safe Technical SEO
- Unique `<title>`, `<meta name="description">`, `rel="canonical"`, and Schema.org `GovernmentOrganization` / `GovernmentService` JSON-LD (served with CSP nonce).
- Valid `sitemap.xml` covering public pages only.
- Never list hidden admin or API paths in `robots.txt` (it leaks attack surface). Enforce authentication plus `X-Robots-Tag: noindex, nofollow` instead.

## 4. Core Web Vitals Targets
- **LCP <= 2.5s**, **INP <= 200ms**, **CLS <= 0.1**.
- Self-host fonts and core JS/CSS bundles: improves load speed, removes third-party tracking/supply-chain risk, and keeps strict CSP rules simple.
