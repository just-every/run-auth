import {fail,json} from '../core.mjs';
import {dispatchPersonLogouts,personLogoutStatements} from '../links/logout.mjs';
import {commit} from './commit.mjs';
import {END_SESSIONS_PERMISSION} from './permissions.mjs';
import {permitted,requireRolePermission} from './policy.mjs';

export const canEndSessions=(state,person)=>person.status==='active'&&permitted(state,END_SESSIONS_PERMISSION,{personId:person.id});

export async function endSessions(ctx,s,data) {
 const personId=data?.personId;
 if(typeof personId!=='string'||!personId.trim())fail('invalid_person');
 const guard=await requireRolePermission(ctx,s,END_SESSIONS_PERMISSION,{personId});
 const person=guard.state.dir.people.get(personId);
 if(person?.status!=='active')fail('role_permission_required',403);
 const reason='administrator_ended_sessions',now=ctx.now();
 const {operationId,results:[,sessions,linked,refreshLogouts,grants]}=await commit(ctx,s,guard,'roles.sessions.end',personId,
  {trigger:guard.state.legacy?'administrator':'scoped_role',reason},
  (won,prepare)=>personLogoutStatements(prepare,won,personId,now,reason));
 await dispatchPersonLogouts(ctx,linked.results,refreshLogouts.results);
 return json({ok:true,operationId,sessions:sessions.meta.changes,refreshGrants:grants.meta.changes,linkedApps:linked.meta.changes});
}
