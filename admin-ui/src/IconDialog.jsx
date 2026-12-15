import { useEffect, useId, useRef, useState } from 'react';

// A native dialog owns focus trapping and background inertness. Backdrop clicks
// intentionally have no dismiss handler; only explicit controls or Escape close.
export default function IconDialog({ open, title, children, onClose, busy = false, fallbackFocus, onAfterClose }) {
  const dialog = useRef(null), returnFocus = useRef(null), titleId = useId();
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    const node = dialog.current;
    if (!node) return;
    let frame, timer;
    if (open) {
      returnFocus.current = document.activeElement;
      if (!node.open) node.showModal();
      frame = requestAnimationFrame(() => setVisible(true));
    } else {
      // Closed dialogs mount alongside the registration card. Only restore
      // focus after a dialog that was actually opened.
      if (!node.open) return;
      setVisible(false);
      const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
      timer = setTimeout(() => {
        node.close();
        const target = returnFocus.current?.isConnected && !returnFocus.current.disabled ? returnFocus.current : fallbackFocus?.current;
        if (target?.isConnected) target.focus();
      }, reduced ? 0 : 180);
    }
    return () => { cancelAnimationFrame(frame); clearTimeout(timer); };
  }, [open]);
  useEffect(() => () => { dialog.current?.close(); }, []);
  return <dialog ref={dialog} className="app-icon-dialog" data-visible={visible} aria-labelledby={titleId} inert={!open}
    aria-busy={busy || undefined} onClose={() => { if (!open) onAfterClose?.(); }} onCancel={event => { event.preventDefault(); if (!busy) onClose(); }}>
    <h2 id={titleId}>{title}</h2>
    {children}
  </dialog>;
}
