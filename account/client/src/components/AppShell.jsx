import { useEffect } from 'react';
import { Outlet } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';
import { useSite } from '../context/SiteContext.jsx';
import Sidebar from './Sidebar.jsx';
import Icon from './Icon.jsx';
import ProfileMenu from './ProfileMenu.jsx';
import { avatarUrl } from '../api.js';
import { AppDirectoryProvider, useAppDirectory } from './apps/AppDirectoryContext';
import AppLauncher, { AppsTrigger } from './apps/AppLauncher';
import './apps/apps.css';

export default function AppShell() {
  const { user } = useAuth();
  return <AppDirectoryProvider key={user.profile.sub}><ShellContents /></AppDirectoryProvider>;
}

function ShellContents() {
  const { user, logout } = useAuth();
  const { shellRef } = useAppDirectory();
  const { siteName } = useSite();
  const p = user.profile;
  // Tab title follows the SSO's site_name setting; skip while unknown.
  useEffect(() => {
    if (siteName) document.title = `${siteName} account`;
  }, [siteName]);
  return (
    <><div className="app app-with-apps" ref={shellRef}>
      <header className="topbar">
        <div className="brand">
          <Icon name="shield-lock" size={20} />
          <span>{siteName || ''} account</span>
        </div>
        <div className="topbar-user">
          <AppsTrigger mobile />
          <ProfileMenu
            name={p.display_name || p.username || 'Your account'}
            email={p.email}
            picture={p.picture ? avatarUrl(p.picture) : null}
            orgName={siteName || ''}
            onSignOut={logout}
          />
        </div>
      </header>
      <div className="body">
        <Sidebar />
        <main className="content">
          <div className="content-inner">
            <Outlet />
          </div>
        </main>
      </div>
    </div><AppLauncher /></>
  );
}
