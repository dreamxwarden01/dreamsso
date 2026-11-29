import { useState } from 'react';
import { iconAssetPath, iconInitials } from './clientIcons.js';

export default function ClientIcon({ client, large = false }) {
  const src = iconAssetPath(client?.icon_asset);
  const [failed, setFailed] = useState(null);
  return <span className={'app-client-icon' + (large ? ' app-client-icon-large' : '')} aria-hidden="true">
    {src && failed !== src ? <img src={src} alt="" referrerPolicy="no-referrer" onError={() => setFailed(src)} /> : iconInitials(client?.name)}
  </span>;
}
