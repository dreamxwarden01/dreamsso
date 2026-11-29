import { useEffect, useRef, useState } from 'react';

export default function IconNotice({ notice, onDetails, onDismiss }) {
  const last = useRef(notice), box = useRef(null), [present, setPresent] = useState(Boolean(notice)), [visible, setVisible] = useState(false);
  if (notice) last.current = notice;
  useEffect(() => {
    let frame, timer;
    if (notice) { setPresent(true); frame = requestAnimationFrame(() => setVisible(true)); }
    else { setVisible(false); timer = setTimeout(() => setPresent(false), 180); }
    return () => { cancelAnimationFrame(frame); clearTimeout(timer); };
  }, [notice]);
  useEffect(() => {
    if (!present || !box.current) return;
    document.body.classList.add('app-icon-notice-visible');
    const measure = () => document.body.style.setProperty('--app-icon-notice-space', `${box.current?.getBoundingClientRect().height || 180}px`);
    const observer = new ResizeObserver(measure); observer.observe(box.current); measure();
    return () => { observer.disconnect(); document.body.classList.remove('app-icon-notice-visible'); document.body.style.removeProperty('--app-icon-notice-space'); };
  }, [present]);
  const value = last.current;
  const spoken = notice ? [notice.title, notice.message].filter(Boolean).join('. ') : '';
  return <>
    <span className="rp-sr-only" role="status">{notice?.kind !== 'error' ? spoken : ''}</span>
    <span className="rp-sr-only" role="alert">{notice?.kind === 'error' ? spoken : ''}</span>
    {present && value && <div ref={box} className="app-icon-notice" data-visible={visible} data-kind={value.kind} inert={!notice}>
      <div className="app-icon-notice-copy"><strong>{value.title}</strong>{value.message && <p>{value.message}</p>}</div>
      {value.details && <button type="button" className="btn" onClick={onDetails}>Details</button>}
      <button type="button" className="iconbtn" onClick={onDismiss} aria-label="Dismiss notification"><svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true"><path d="m4 4 8 8m0-8-8 8" /></svg></button>
    </div>}
  </>;
}
