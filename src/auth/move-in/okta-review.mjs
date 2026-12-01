// All lookups resolve within this batch. A repeated source ID has no target.
function indexById(records,key) {
 const index=new Map();
 for(const record of records) {
  const id=record[key];
  index.set(id,index.has(id)?null:record);
 }
 return index;
}

function reference(index,id,kind) {
 const match=index.get(id);
 if(!match)return {id,reasons:[`${match===null?'ambiguous':'missing'}_${kind}`]};
 if(kind==='user')return {id,label:match.displayName||match.email,rowIndex:match.idx,reasons:match.reasons};
 return {id,label:match.label,reasons:match.reasons};
}

function inventory(records,kind,mode,supported,unsupported) {
 const index=indexById(records,'id');
 return records.map(record=>({...record,reasons:[
  ...(index.get(record.id)===null?[`ambiguous_${kind}`]:[]),
  ...(supported.includes(record[mode])?[]:[unsupported]),
 ]}));
}

export function oktaReview(snapshot,rows) {
 const groups=inventory(snapshot.groups,'group','type',['OKTA_GROUP'],'source_managed_group');
 const apps=inventory(snapshot.apps,'app','mode',['SAML_2_0','OPENID_CONNECT'],'unsupported_app');
 const groupIndex=indexById(groups,'id'),appIndex=indexById(apps,'id'),users=indexById(rows,'sourceId');
 const assignments=[];
 function add(pages,kind,fromIndex,fromKind,toIndex,toKind) {
  const occurrences=new Map();
  for(const page of pages)for(const record of page.records) {
   const key=JSON.stringify([record.id,page.id]);
   occurrences.set(key,(occurrences.get(key)??0)+1);
  }
  for(const page of pages)for(const record of page.records) {
   const from=reference(fromIndex,record.id,fromKind),to=reference(toIndex,page.id,toKind);
   const reasons=[...from.reasons,...to.reasons];
   if(occurrences.get(JSON.stringify([record.id,page.id]))>1)reasons.push('duplicate_assignment');
   if(kind==='app_user'&&record.scope!=='USER')reasons.push(record.scope==='GROUP'?'inherited_assignment':'unknown_assignment_scope');
   assignments.push({kind,from,to,scope:record.scope||null,...(record.priority===undefined?{}:{priority:record.priority}),reasons});
  }
 }
 add(snapshot.groupMembers,'group_member',users,'user',groupIndex,'group');
 add(snapshot.appUsers,'app_user',users,'user',appIndex,'app');
 add(snapshot.appGroups,'app_group',groupIndex,'group',appIndex,'app');
 return {groups,apps,assignments,omittedFields:snapshot.omittedFields??null};
}
