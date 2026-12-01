import {one} from '../core.mjs';
import {settingsColumns,SETTINGS_SQL} from '../saml/apps.mjs';

export const samlEntityInUse=async(ctx,entityId)=>Boolean(await one(ctx,'SELECT 1 FROM auth_apps WHERE entity_id=?',entityId));

export function createSamlApp(ctx,settings,{id,recipe=null,actorId,clause,args,now=ctx.now()}) {
 const columns=settingsColumns(settings);
 return ctx.db.prepare(`INSERT INTO auth_apps(id,recipe,${SETTINGS_SQL},created_by,created_at,updated_at) SELECT ?,?,${columns.map(()=>'?').join(',')},?,?,? WHERE ${clause}`)
  .bind(id,recipe,...columns,actorId,now,now,...args);
}
