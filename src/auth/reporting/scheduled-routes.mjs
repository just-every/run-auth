import {all,one,random,json,fail,requireSession,AuthError} from '../core.mjs';
import {roleState} from '../roles/state.mjs';
import {requireHardware,roleGuard,permitted,assertPermission} from '../roles/policy.mjs';
import {requireLocalEmail,freshLocalEmail} from '../local-email.mjs';
import {commit} from '../roles/commit.mjs';
import {MFA_REPORT,MFA_COLUMNS,PERSON_COLUMNS,iso} from './mfa.mjs';
import {csvReport} from './reports.mjs';
import {MAX_RECIPIENTS,firstRunAt,reportSchedulesModel,verifiedAddress,canReceive,exportGroup} from './schedules.mjs';

export const MFA_SCHEDULES = '/api/auth/reports/mfa-enrollment/schedules';
const RUNS = '/api/auth/reports/mfa-enrollment/runs/';
const ID = /^[A-Za-z0-9_-]{43}$/;
export const reportDownloadPath = id => typeof id==='string' && ID.test(id) ? RUNS+id : null;
export const isScheduledReportRead = path => path===MFA_SCHEDULES || path.startsWith(RUNS);
export const isScheduledReportAction = path => path===MFA_SCHEDULES || path===MFA_SCHEDULES+'/disable';
const redirect = location => new Response(null,{status:303,headers:{location,'cache-control':'no-store'}});

export async function scheduledReportsRead(ctx,request,path) {
 if (path===MFA_SCHEDULES) {
  await requireSession(ctx,request,true);
  return json(await reportSchedulesModel(ctx),200,{'cache-control':'no-store'});
 }
 const id=path.slice(RUNS.length);
 if (!path.startsWith(RUNS) || !reportDownloadPath(id)) fail('report_run_not_found',404);
 const browser = (request.headers.get('accept')??'').includes('text/html');
 let s;
 try {
  s=await requireSession(ctx,request);
  requireHardware(s);
 } catch (error) {
  if (browser && error instanceof AuthError && ['sign_in_required','passkey_admin_required'].includes(error.message)) {
   return redirect('/signin?stepup=1&returnTo='+encodeURIComponent(path));
  }
  throw error;
 }
 const state=await roleState(ctx,s);
 assertPermission(state,'audit.export',{write:false});
 const available = `FROM auth_mfa_report_runs r JOIN auth_mfa_report_schedules a ON a.id=r.schedule_id
  JOIN auth_mfa_report_deliveries d ON d.run_id=r.id
  JOIN auth_mfa_report_recipients t ON t.schedule_id=r.schedule_id AND t.person_id=d.person_id
  JOIN oa_operators p ON p.id=d.person_id AND p.email=t.email AND p.status='active'
  JOIN auth_emails e ON e.person_id=p.id AND e.proof_kind='work'
  WHERE r.id=? AND d.person_id=? AND r.expires_at>? AND a.disabled_at IS NULL
  AND d.state IN ('dispatching','sent','failed')`;
 const args=[id,s.person_id,ctx.now()];
 const report=await one(ctx,'SELECT r.*,a.group_id '+available,...args);
 if (!report) fail('report_run_not_found',404);
 if (!exportGroup(state,report.group_id)) fail('role_permission_required',403);
 if (browser && !freshLocalEmail(ctx,s)) return redirect('/app/methods?reportRun='+id+'#email-confirmation');
 requireLocalEmail(ctx,s);
 const stored=await all(ctx,'SELECT person_id,snapshot FROM auth_mfa_report_rows WHERE run_id=? ORDER BY person_id',id);
 if (stored.length!==report.row_count) fail('report_run_not_found',404);
 if (stored.some(row=>!permitted(state,'audit.export',{personId:row.person_id,write:false}))) fail('role_permission_required',403);
 const rows=stored.map(row=>JSON.parse(row.snapshot));
 const guard=roleGuard(ctx,s,state);
 await commit(ctx,s,{clause:`${guard.clause} AND EXISTS(SELECT 1 ${available})
   AND (SELECT COUNT(*) FROM auth_mfa_report_rows WHERE run_id=?)=?`,
  args:[...guard.args,id,s.person_id,ctx.now(),id,report.row_count]},'reports.export',id,{
   report:MFA_REPORT,asOf:report.captured_at,rowCount:rows.length,filters:{group:report.group_id,workerType:null,department:null},
  });
 return csvReport({report:MFA_REPORT,asOf:iso(report.captured_at),columns:['asOf',...PERSON_COLUMNS,...MFA_COLUMNS],rows});
}

export async function scheduledReportAction(ctx,request,path,data) {
 const s=await requireSession(ctx,request,true);
 requireLocalEmail(ctx,s);
 if (!data || typeof data!=='object' || Array.isArray(data)) fail('invalid_report_schedule');
 const state=await roleState(ctx,s),guard=roleGuard(ctx,s,state);
 if (path===MFA_SCHEDULES+'/disable') {
  if (typeof data.id!=='string' || !ID.test(data.id)) fail('report_schedule_not_found',404);
  await commit(ctx,s,{clause:`${guard.clause} AND EXISTS(SELECT 1 FROM auth_mfa_report_schedules WHERE id=? AND disabled_at IS NULL)`,
   args:[...guard.args,data.id]},'reports.schedule_disabled',data.id,{},(won,p)=>[
    p(`UPDATE auth_mfa_report_schedules SET disabled_at=? WHERE id=? AND ${won.clause}`,ctx.now(),data.id,...won.args),
    p(`DELETE FROM auth_mfa_report_runs WHERE schedule_id=? AND ${won.clause}`,data.id,...won.args),
   ]);
  return json({ok:true});
 }
 if (!state.dir.groups.some(group=>group.id===data.groupId)) fail('report_group_required');
 const recipientIds=Array.isArray(data.recipients)?data.recipients:[data.recipients];
 if (!recipientIds.length || recipientIds.length>MAX_RECIPIENTS || recipientIds.some(id=>typeof id!=='string' || !id) ||
     new Set(recipientIds).size!==recipientIds.length) fail('invalid_report_recipients');
 const nextAt=firstRunAt(data.firstRunAt,ctx.now());
 const recipients=(await all(ctx,verifiedAddress+' AND p.id IN (SELECT value FROM json_each(?))',JSON.stringify(recipientIds)));
 if (recipientIds.length!==recipients.length || recipients.some(person=>!canReceive(ctx,state,person.id,data.groupId))) {
  fail('report_recipient_export_required',403);
 }
 const id=random(),stored=JSON.stringify(recipients);
 const recipientFence=`(SELECT COUNT(*) FROM json_each(?) j JOIN oa_operators p
  ON p.id=json_extract(j.value,'$.id') AND p.email=json_extract(j.value,'$.email') AND p.status='active'
  JOIN auth_emails e ON e.person_id=p.id AND e.proof_kind='work')=?`;
 await commit(ctx,s,{clause:`${guard.clause} AND ${recipientFence}`,args:[...guard.args,stored,recipients.length]},
  'reports.schedule_created',id,{group:data.groupId,recipientCount:recipients.length},(won,p)=>[
   p(`INSERT INTO auth_mfa_report_schedules(id,group_id,person_id,next_at,created_at) SELECT ?,?,?,?,? WHERE ${won.clause}`,
    id,data.groupId,s.person_id,nextAt,ctx.now(),...won.args),
   p(`INSERT INTO auth_mfa_report_recipients(schedule_id,person_id,email)
    SELECT ?,json_extract(value,'$.id'),json_extract(value,'$.email') FROM json_each(?) WHERE ${won.clause}`,
    id,stored,...won.args),
  ]);
 return json({id,nextAt},201);
}
