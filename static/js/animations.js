/**
 * ScanSphareG — Animations & Visual Effects
 */

(function () {
    'use strict';

    /* ── Scroll-reveal with IntersectionObserver ─────────────────── */
    function initReveal() {
        const targets = document.querySelectorAll(
            '.reveal, .reveal-left, .reveal-right, ' +
            '.feature-card, .expert-card, .why-card, .stat-card, .stat-item'
        );

        const io = new IntersectionObserver((entries) => {
            entries.forEach((entry, i) => {
                if (entry.isIntersecting) {
                    // Stagger cards in a grid
                    const delay = entry.target.dataset.delay || 0;
                    setTimeout(() => {
                        entry.target.classList.add('visible');
                        entry.target.style.opacity  = '1';
                        entry.target.style.transform = 'translateY(0) translateX(0)';
                    }, Number(delay));
                    io.unobserve(entry.target);
                }
            });
        }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });

        // Add stagger delay to grid children
        document.querySelectorAll('.features-grid .feature-card').forEach((el, i) => {
            el.classList.add('reveal');
            el.style.transition = `opacity 0.55s ${i * 0.1}s ease, transform 0.55s ${i * 0.1}s ease`;
        });

        document.querySelectorAll('.experts-grid .expert-card').forEach((el, i) => {
            el.classList.add('reveal');
            el.style.transition = `opacity 0.55s ${i * 0.1}s ease, transform 0.55s ${i * 0.1}s ease`;
        });

        document.querySelectorAll('.why-grid .why-card').forEach((el, i) => {
            el.classList.add('reveal');
            el.style.transition = `opacity 0.55s ${i * 0.1}s ease, transform 0.55s ${i * 0.1}s ease`;
        });

        // Re-query after class additions
        document.querySelectorAll(
            '.reveal, .reveal-left, .reveal-right'
        ).forEach(el => io.observe(el));
    }

    /* ── Hero particle canvas ────────────────────────────────────── */
    function initParticles() {
        const canvas = document.getElementById('hero-particles');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        let W, H, particles = [], raf;

        function resize() {
            W = canvas.width  = canvas.offsetWidth;
            H = canvas.height = canvas.offsetHeight;
        }

        function makeParticle() {
            return {
                x: Math.random() * W,
                y: H + 10,
                r: Math.random() * 3 + 1,
                speed: Math.random() * 0.6 + 0.3,
                vx: (Math.random() - 0.5) * 0.5,
                opacity: Math.random() * 0.5 + 0.2,
                color: `hsl(${200 + Math.random() * 30}, 70%, ${55 + Math.random() * 25}%)`,
            };
        }

        function spawnParticles() {
            for (let i = 0; i < 55; i++) {
                const p = makeParticle();
                p.y = Math.random() * H; // random start
                particles.push(p);
            }
        }

        function draw() {
            ctx.clearRect(0, 0, W, H);

            // Spawn new ones
            if (Math.random() < 0.3) particles.push(makeParticle());

            particles.forEach((p, i) => {
                p.y -= p.speed;
                p.x += p.vx;
                p.opacity -= 0.001;

                ctx.save();
                ctx.globalAlpha = Math.max(0, p.opacity);
                ctx.beginPath();
                ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
                ctx.fillStyle = p.color;
                ctx.fill();
                ctx.restore();

                if (p.y < -10 || p.opacity <= 0) particles.splice(i, 1);
            });

            raf = requestAnimationFrame(draw);
        }

        window.addEventListener('resize', resize);
        resize();
        spawnParticles();
        draw();
    }

    /* ── Animated number counters ─────────────────────────────────── */
    function animateNumber(el, target, duration) {
        const start = performance.now();
        const from = 0;
        function step(now) {
            const progress = Math.min((now - start) / duration, 1);
            const ease = 1 - Math.pow(1 - progress, 3);
            el.textContent = Math.round(from + (target - from) * ease);
            if (progress < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
    }

    // Observe stat numbers and animate when visible
    function initCounters() {
        const io = new IntersectionObserver((entries) => {
            entries.forEach(entry => {
                if (entry.isIntersecting) {
                    const el = entry.target;
                    const val = parseInt(el.textContent, 10);
                    if (!isNaN(val)) animateNumber(el, val, 1000);
                    io.unobserve(el);
                }
            });
        }, { threshold: 0.4 });

        document.querySelectorAll('.stat-value, .stat-number, .risk-score-value, .breakdown-count, .risk-value')
            .forEach(el => io.observe(el));
    }

    /* ── Scan button ripple effect ────────────────────────────────── */
    function initRipple() {
        document.querySelectorAll('.btn').forEach(btn => {
            btn.addEventListener('click', function (e) {
                const rect = this.getBoundingClientRect();
                const ripple = document.createElement('span');
                ripple.style.cssText = `
                    position:absolute;
                    border-radius:50%;
                    background:rgba(255,255,255,0.4);
                    width:6px; height:6px;
                    top:${e.clientY - rect.top - 3}px;
                    left:${e.clientX - rect.left - 3}px;
                    animation:rippleOut 0.6s ease forwards;
                    pointer-events:none;
                `;
                this.style.position = 'relative';
                this.style.overflow = 'hidden';
                this.appendChild(ripple);
                setTimeout(() => ripple.remove(), 700);
            });
        });
    }

    /* ── Navbar active link highlight ─────────────────────────────── */
    function initNavHighlight() {
        const path = window.location.pathname;
        document.querySelectorAll('.nav-link').forEach(link => {
            if (link.getAttribute('href') === path) {
                link.style.color = 'var(--accent-primary)';
                link.style.fontWeight = '800';
            }
        });
    }

    /* ── Hero typewriter effect ───────────────────────────────────── */
    function initTypewriter() {
        const el = document.querySelector('.hero-title');
        if (!el) return;
        const text = el.textContent;
        el.textContent = '';
        el.style.borderRight = '3px solid var(--accent-primary)';

        let i = 0;
        function type() {
            if (i < text.length) {
                el.textContent += text[i++];
                setTimeout(type, 55);
            } else {
                // Remove cursor after done
                setTimeout(() => { el.style.borderRight = 'none'; }, 600);
            }
        }
        setTimeout(type, 400);
    }

    /* ── Scan-form pulse on focus ─────────────────────────────────── */
    function initScanInputFx() {
        const input = document.getElementById('scan-query');
        if (!input) return;
        const container = input.closest('.scan-container');
        input.addEventListener('focus', () => {
            if (container) container.style.transform = 'scale(1.01)';
        });
        input.addEventListener('blur', () => {
            if (container) container.style.transform = '';
        });
    }

    /* ── Tab switch slide animation ────────────────────────────────── */
    function initTabAnim() {
        document.querySelectorAll('.scan-tab').forEach(tab => {
            tab.addEventListener('click', function () {
                const form = document.querySelector('.scan-form');
                if (form) {
                    form.style.animation = 'none';
                    void form.offsetWidth; // reflow
                    form.style.animation = 'fadeInUp 0.3s ease';
                }
            });
        });
    }

    /* ── Results section entrance ──────────────────────────────────── */
    function initResultsAnim() {
        const resultsSection = document.getElementById('results-section');
        if (!resultsSection) return;

        const observer = new MutationObserver(() => {
            if (resultsSection.style.display !== 'none') {
                resultsSection.style.animation = 'none';
                void resultsSection.offsetWidth;
                resultsSection.style.animation = 'fadeInUp 0.5s ease';

                // Animate stat values
                document.querySelectorAll('.stat-value, .risk-score-value').forEach(el => {
                    const val = parseInt(el.textContent, 10);
                    if (!isNaN(val)) animateNumber(el, val, 900);
                });
            }
        });

        observer.observe(resultsSection, { attributes: true, attributeFilter: ['style'] });
    }

    /* ── Floating shield particles on hero logo ──────────────────── */
    function initLogoParticles() {
        const logo = document.querySelector('.hero-logo-main');
        if (!logo) return;
        logo.addEventListener('mouseenter', () => {
            logo.style.filter = 'drop-shadow(0 0 30px rgba(21,101,192,0.8)) brightness(1.1)';
        });
        logo.addEventListener('mouseleave', () => {
            logo.style.filter = 'drop-shadow(0 8px 24px rgba(21,101,192,0.4))';
        });
    }

    /* ── Tilt effect on cards ──────────────────────────────────────── */
    function initCardTilt() {
        document.querySelectorAll('.feature-card, .expert-card, .why-card').forEach(card => {
            card.addEventListener('mousemove', function (e) {
                const rect = this.getBoundingClientRect();
                const cx = rect.left + rect.width / 2;
                const cy = rect.top  + rect.height / 2;
                const dx = (e.clientX - cx) / (rect.width  / 2);
                const dy = (e.clientY - cy) / (rect.height / 2);
                this.style.transform = `translateY(-8px) rotateX(${-dy * 5}deg) rotateY(${dx * 5}deg)`;
            });
            card.addEventListener('mouseleave', function () {
                this.style.transform = '';
            });
        });
    }

    /* ── Smooth page-transition out ────────────────────────────────── */
    function initPageTransition() {
        document.querySelectorAll('a[href]').forEach(link => {
            const href = link.getAttribute('href');
            if (!href || href.startsWith('#') || href.startsWith('tel:') ||
                href.startsWith('https://wa.me') || href.startsWith('mailto:') ||
                link.target === '_blank') return;
            link.addEventListener('click', function (e) {
                e.preventDefault();
                document.body.style.opacity    = '0';
                document.body.style.transform  = 'translateY(-10px)';
                document.body.style.transition = 'opacity 0.25s ease, transform 0.25s ease';
                setTimeout(() => { window.location.href = href; }, 260);
            });
        });
    }

    /* ── Init all ──────────────────────────────────────────────────── */
    function init() {
        initNavHighlight();
        initReveal();
        initParticles();
        initCounters();
        initRipple();
        initTypewriter();
        initScanInputFx();
        initTabAnim();
        initResultsAnim();
        initLogoParticles();
        initCardTilt();
        initPageTransition();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    // Re-init counters after dynamic content loads
    window.addEventListener('scanResultsDisplayed', initCounters);
})();
