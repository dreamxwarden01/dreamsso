import { useEffect } from 'react';
import { lockBodyScroll } from './bodyScrollLock.js';

// Reusable centered modal: Escape or overlay-click closes; body scroll locked
// while open. (Will also back the step-up prompt later.)
export default function Modal({ title, onClose, children, fade = false, closing = false }) {
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [onClose]);

  // Inline close handlers can change on every edit. Keep the page locked throughout.
  useEffect(lockBodyScroll, []);

  return (
    <div className={`modal-overlay${fade ? ' modal-fade' : ''}`} inert={closing} onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : undefined} onClick={(e) => e.stopPropagation()}>
        {title && <h3 className="modal-title">{title}</h3>}
        {children}
      </div>
    </div>
  );
}
