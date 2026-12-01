import {all,run,fail} from '../core.mjs';
import {permitted} from '../roles/policy.mjs';
import {roleStateFor} from '../roles/state.mjs';

export const WEEK = 7 * 86400000;
export const MAX_RECIPIENTS = 20;
export const activeAdministrator = "SELECT 1 FROM oa_operators WHERE id=? AND status='active' AND role IN ('owner','admin')";
export const epochIs = 'EXISTS(SELECT 1 FROM auth_role_epoch WHERE id=1 AND epoch=?)';
export const verifiedAddress = `SELECT p.id,p.email FROM oa_operators p
 JOIN auth_emails e ON e.person_id=p.id AND e.proof_kind='work' WHERE p.status='active'`;
export const exportGroup = (state,groupId) => permitted(state,'audit.export',{groupId,write:false});
export const exportReportRows = (state,rows) => rows.every(row=>permitted(state,'audit.export',{personId:row.person_id,write:false}));
export function canReceive(ctx,state,personId,groupId) {
 return state.dir.people.get(personId)?.status==='active' &&
  exportGroup(roleStateFor(ctx,state,personId),groupId);
}

export async function reportSchedulesModel(ctx) {
 const [groups,people,schedules,recipients] = await Promise.all([
  all(ctx,'SELECT id,name FROM auth_groups ORDER BY name,id'),
  all(ctx,verifiedAddress+' ORDER BY p.email'),
  all(ctx,`SELECT s.id,s.group_id AS groupId,s.next_at AS nextAt,
   r.captured_at AS lastAt,r.row_count AS rowCount,
   (SELECT COUNT(*) FROM auth_mfa_report_deliveries d WHERE d.run_id=r.id AND d.state='sent') AS sent
   FROM auth_mfa_report_schedules s LEFT JOIN auth_mfa_report_runs r ON r.id=(
    SELECT id FROM auth_mfa_report_runs WHERE schedule_id=s.id ORDER BY due_at DESC LIMIT 1)
   WHERE s.disabled_at IS NULL ORDER BY s.next_at,s.id`),
  all(ctx,`SELECT r.schedule_id,r.email FROM auth_mfa_report_recipients r
   JOIN auth_mfa_report_schedules s ON s.id=r.schedule_id WHERE s.disabled_at IS NULL ORDER BY r.email`),
 ]);
 const addresses = new Map();
 for (const recipient of recipients) {
  if (!addresses.has(recipient.schedule_id)) addresses.set(recipient.schedule_id,[]);
  addresses.get(recipient.schedule_id).push(recipient.email);
 }
 return {groups,people,schedules:schedules.map(schedule=>({...schedule,recipients:addresses.get(schedule.id)??[]})),mailAvailable:Boolean(ctx.mail)};
}

export async function disableSchedule(ctx,id) {
 await run(ctx,'UPDATE auth_mfa_report_schedules SET disabled_at=? WHERE id=? AND disabled_at IS NULL',ctx.now(),id);
}

export function firstRunAt(value,now) {
 // The form's datetime-local value is explicitly labelled UTC.
 const timestamp = typeof value==='number' ? value :
  typeof value==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(value) ? Date.parse(value+'Z') : NaN;
 if (!Number.isSafeInteger(timestamp) || timestamp<=now || timestamp>now+WEEK ||
     typeof value==='string' && new Date(timestamp).toISOString().slice(0,16)!==value) fail('invalid_report_first_run');
 return timestamp;
}
