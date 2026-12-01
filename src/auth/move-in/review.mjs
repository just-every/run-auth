// What the owner needs to decide for each staged row. Classification is pure:
// it reads the rows plus the current people, so a review is always current.
import {addressOf,mailboxOf,FORMULA} from './parse.mjs';

// Reasons that make a row impossible to admit, and reasons that only start it unselected.
export const BLOCKING=['owner_address','existing_person','refused_domain','invalid_email','conflicting_source_id','existing_source_id','duplicate_source_id'];
export const CAUTION=['duplicate_in_file','disabled_at_source','unconfirmed_source_status','formula_text'];

const reserved=(ctx,email)=>!ctx.local&&/\.(localhost|test|invalid)$/.test(email);
export function classify(ctx,rows,people,{reviewUnknownStatus=false,admittedSubjects=null,uniqueSourceIds=false}={}) {
 const byEmail=new Map(people.map(p=>[p.email,p])),mailboxes=new Map(),sourceEmails=new Map(),sourceIds=new Map();
 if(uniqueSourceIds)for(const row of rows)sourceIds.set(row.sourceId,(sourceIds.get(row.sourceId)??0)+1);
 for(const row of rows)if(row.email&&!row.emailProblem){
  const key=mailboxOf(row.email);mailboxes.set(key,(mailboxes.get(key)??0)+1);
  if(admittedSubjects&&row.sourceId){
   if(!sourceEmails.has(row.sourceId))sourceEmails.set(row.sourceId,new Set());
   sourceEmails.get(row.sourceId).add(row.email);
  }
 }
 return rows.map(row=>{
  const reasons=[],person=row.email?byEmail.get(row.email):null;
  if(row.emailProblem==='invalid_email'||!row.email)reasons.push('invalid_email');
  else if(row.emailProblem==='refused_domain'||reserved(ctx,row.email))reasons.push('refused_domain');
  if(person?.role==='owner')reasons.push('owner_address');
  else if(person&&!(uniqueSourceIds&&row.status==='admitted'&&row.personId===person.id))reasons.push('existing_person');
  if(row.email&&!row.emailProblem&&mailboxes.get(mailboxOf(row.email))>1)reasons.push('duplicate_in_file');
  if(sourceIds.get(row.sourceId)>1)reasons.push('duplicate_source_id');
  else if(sourceEmails.get(row.sourceId)?.size>1)reasons.push('conflicting_source_id');
  if((!row.status||row.status==='staged')&&admittedSubjects?.has(row.sourceId))reasons.push('existing_source_id');
  if(row.disabled===true)reasons.push('disabled_at_source');
  if(reviewUnknownStatus&&row.disabled===null)reasons.push('unconfirmed_source_status');
  if(row.formulaName)reasons.push('formula_text');
  const admittable=!reasons.some(r=>BLOCKING.includes(r));
  return {...row,reasons,admittable,selected:admittable&&!reasons.some(r=>CAUTION.includes(r))};
 });
}


// A stored row back in the parser's shape: the address and name checks are pure,
// so they give the same answer as at staging.
export function stagedShape(row) {
 const name=row.display_name||'';
 return {idx:row.idx,sourceId:row.source_id,email:row.email,emailProblem:row.email?addressOf(row.email).problem:'invalid_email',displayName:row.display_name,formulaName:FORMULA.test(name),disabled:row.disabled===null?null:Boolean(row.disabled),groups:JSON.parse(row.groups),status:row.status,personId:row.person_id,invitedAt:row.invited_at};
}
