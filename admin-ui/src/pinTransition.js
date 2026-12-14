// Keep the app chrome in place when an approved registration opens. A router
// transition can commit on a later frame, so observe the destination heading.
export async function showPinned(stage, apply) {
  if (!stage) { apply(); return; }
  const root = document.documentElement;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const oldHeading = stage.querySelector('h1');
  const offset = Math.min(scrollY, Math.max(0, scrollY + stage.getBoundingClientRect().top -
    (document.querySelector('.topbar')?.offsetHeight || 0) - 16));
  const fp = stage.querySelector('.rp-root-fingerprint')?.getBoundingClientRect();
  const carry = fp && fp.top > 60 && fp.bottom < innerHeight && fp.top < innerHeight * .73 && innerWidth > 720;
  let changed = false;
  const move = async () => {
    if (changed || !oldHeading?.isConnected) return;
    changed = true;
    apply();
    if (stage.contains(oldHeading)) {
      await new Promise(resolve => {
        const observer = new MutationObserver(() => { if (!stage.contains(oldHeading)) done(); });
        const done = () => { observer.disconnect(); clearTimeout(timer); resolve(); };
        const timer = setTimeout(done, 500);
        observer.observe(stage, { childList: true, subtree: true });
      });
    }
    const heading = stage.querySelector('h1.app-client-heading');
    if (heading && heading !== oldHeading) {
      window.scrollTo({ top: offset, behavior: 'instant' });
      heading.focus({ preventScroll: true });
    }
  };

  if (reduce || document.hidden) return move();
  if (document.startViewTransition) {
    root.dataset.pin = 'out';
    if (carry) stage.classList.add('carry-root');
    try {
      await document.startViewTransition(async () => { await move(); root.dataset.pin = 'in'; }).finished;
    } catch { await move(); }
    finally { delete root.dataset.pin; stage.classList.remove('carry-root'); }
  } else {
    let exit, enter;
    try {
      exit = stage.animate([{opacity:1},{opacity:0, transform:'translateY(-5px)'}],
        {duration:115,easing:'ease-in',fill:'forwards'});
      await exit.finished;
      await move();
      enter = stage.animate([{opacity:0,transform:'translateY(8px)'},{opacity:1,transform:'translateY(0)'}],
        {duration:210,easing:'cubic-bezier(.2,.75,.22,1)',fill:'both'});
      await enter.finished;
    } catch { await move(); }
    finally { exit?.cancel(); enter?.cancel(); }
  }
}
