(() => {
  const prefersReduced =
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const progressBar = document.querySelector(".scroll-progress-bar");
  const topbar = document.querySelector(".topbar");
  let ticking = false;

  function updateScrollChrome() {
    const scrollY = window.scrollY || window.pageYOffset || 0;
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    const ratio = docHeight > 0 ? Math.min(1, Math.max(0, scrollY / docHeight)) : 0;
    if (progressBar) progressBar.style.transform = `scaleX(${ratio.toFixed(4)})`;
    if (topbar) topbar.classList.toggle("is-scrolled", scrollY > 32);
    ticking = false;
  }

  window.addEventListener("scroll", () => {
    if (!ticking) {
      window.requestAnimationFrame(updateScrollChrome);
      ticking = true;
    }
  }, { passive: true });
  updateScrollChrome();

  const storyRoot = document.querySelector("[data-story-root]");
  if (storyRoot) {
    const steps = Array.from(storyRoot.querySelectorAll("[data-story-step]"));
    const frames = Array.from(storyRoot.querySelectorAll("[data-story-frame]"));

    function activateChapter(index) {
      steps.forEach((step, i) => {
        const active = i === index;
        step.classList.toggle("is-active", active);
        step.setAttribute("aria-current", active ? "step" : "false");
      });
      frames.forEach((frame, i) => {
        frame.classList.toggle("is-active", i === index);
      });
    }

    steps.forEach((step, idx) => {
      step.addEventListener("click", () => activateChapter(idx));
      step.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          activateChapter(idx);
        }
      });
    });

    activateChapter(0);

    if (!prefersReduced) {
      const hasGsap =
        typeof window.gsap !== "undefined" &&
        typeof window.ScrollTrigger !== "undefined";
      if (hasGsap) {
        window.gsap.registerPlugin(window.ScrollTrigger);
        const mm = window.gsap.matchMedia();
        mm.add("(min-width: 1024px) and (prefers-reduced-motion: no-preference)", () => {
          steps.forEach((step, idx) => {
            window.ScrollTrigger.create({
              trigger: step,
              start: "top 58%",
              end: "bottom 42%",
              onEnter: () => activateChapter(idx),
              onEnterBack: () => activateChapter(idx),
            });
          });
        });
      } else if ("IntersectionObserver" in window) {
        const stepObserver = new IntersectionObserver(
          (entries) => {
            entries.forEach((entry) => {
              if (entry.isIntersecting) {
                const idx = steps.indexOf(entry.target);
                if (idx >= 0) activateChapter(idx);
              }
            });
          },
          { rootMargin: "-35% 0px -45% 0px", threshold: 0.1 },
        );
        steps.forEach((s) => stepObserver.observe(s));
      }
    }
  }

  if (!prefersReduced && "IntersectionObserver" in window) {
    const revealEls = Array.from(document.querySelectorAll("[data-reveal]"));
    if (revealEls.length > 0) {
      document.documentElement.classList.add("motion-ready");
      const revealObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              entry.target.classList.add("is-visible");
              revealObserver.unobserve(entry.target);
            }
          });
        },
        { rootMargin: "0px 0px -8% 0px", threshold: 0.06 },
      );
      revealEls.forEach((el) => revealObserver.observe(el));
    }
  }
})();
