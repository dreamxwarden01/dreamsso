import { useState } from 'react';
import { appIconUrl, appInitials } from './appDirectory';
import './apps.css';

export default function AppIcon({ name, asset, size = 32 }) {
  const src = appIconUrl(asset), [failed, setFailed] = useState(null);
  const show = src && src !== failed;
  return <span className={`ap-icon${show ? '' : ' ap-monogram'}`} style={{ '--ap-icon-size': `${size}px` }} aria-hidden="true">
    {show ? <img key={src} src={src} alt="" width={size} height={size} decoding="async" onError={() => setFailed(src)} /> : appInitials(name)}
  </span>;
}
