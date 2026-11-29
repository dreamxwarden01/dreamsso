import type pg from 'pg';
import { config } from './config.js';
import { registeredLaunchUri } from './appDisplay.js';
export interface DirectoryApp {client_id:string;name:string;launch_uri:string;description:string|null;icon_asset:string|null}
export const DIRECTORY_SQL=`WITH resolved AS (
 SELECT c.client_id,c.name,c.launch_uri,c.description,c.icon_asset,c.redirect_uris,
 cat.client_id IS NOT NULL AS managed,
 CASE WHEN ov.user_sub IS NOT NULL THEN ov.app_role_id
 WHEN od.role_slug IS NOT NULL THEN od.app_role_id ELSE cat.default_role_id END AS role_id
 FROM identities i CROSS JOIN oauth_clients c
 LEFT JOIN user_app_role_overrides ov ON ov.user_sub=i.sub AND ov.client_id=c.client_id
 LEFT JOIN user_org_roles ur ON ur.user_sub=i.sub
 LEFT JOIN org_role_app_defaults od ON od.role_slug=ur.org_role_slug AND od.client_id=c.client_id
 LEFT JOIN app_role_catalogs cat ON cat.client_id=c.client_id
 WHERE i.sub=$1::uuid AND i.status='active' AND i.deleted_at IS NULL
 AND c.disabled_at IS NULL AND c.client_id<>$2 AND c.launch_uri IS NOT NULL
)
SELECT r.client_id,r.name,r.launch_uri,r.description,r.icon_asset,r.redirect_uris
 FROM resolved r LEFT JOIN app_roles ar ON ar.client_id=r.client_id AND ar.role_id=r.role_id
 WHERE NOT r.managed OR ar.role_id IS NOT NULL ORDER BY lower(r.name),r.client_id`;
export async function authorizedApps(db:Pick<pg.Pool,'query'>,subject:string,accountClientId=config.accountClientId):Promise<DirectoryApp[]> {
 const {rows}=await db.query(DIRECTORY_SQL,[subject,accountClientId]);
 return rows.flatMap(row=>{const launch=registeredLaunchUri(row);return launch?[{client_id:row.client_id,name:row.name,launch_uri:launch,description:row.description,icon_asset:row.icon_asset}]:[]});
}
