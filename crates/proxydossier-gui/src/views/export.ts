import { report } from "../app";
import { clean, h, plural } from "../lib/dom";
import { structuredExport, type ProfileView } from "../lib/ipc";
import { actions, busy, button, dialogTitle, showDialog, toast } from "../lib/ui";
import { startShare } from "./share";

export function openExport(profile:ProfileView):void{
  const close=showDialog([dialogTitle("export-title",`Export ${clean(profile.display_name,80)}`),
    h("p",{class:"pl-small pl-muted"},"Choose an encrypted copy to share, or a readable structured file."),
    button("primary","Encrypted vault copy",()=>{close();void startShare(profile.uuid);},{block:true}),
    button("outline","Plaintext TOML",()=>{close();void review("toml");},{block:true}),
    button("outline","Plaintext JSON",()=>{close();void review("json");},{block:true}),
    actions(button("secondary","Cancel",()=>close()))],{labelledBy:"export-title"});
  async function review(format:"json"|"toml"){
    try{
      const plan=await structuredExport.review(profile.uuid,format);if(!plan)return;
      const save=button("primary","Write plaintext export",()=>void write());
      const dismiss=showDialog([dialogTitle("export-review-title","Review plaintext export"),
        h("p",{class:"pl-note pl-note--warn pl-small"},"This file is not encrypted. Anyone with access can read the profile, related names and sources. Attachments are excluded."),
        h("div",{class:"change-box flex flex-col gap-2"},h("div",{class:"font-semibold break-anywhere"},clean(plan.file,150)),
          h("p",{class:"pl-small"},[plural(plan.people,"person","people"),plural(plan.aliases,"name","names"),plural(plan.fields,"field","fields"),plural(plan.notes,"note","notes"),plural(plan.relationships,"relationship","relationships"),plural(plan.sources,"source","sources")].join(", ")),
          h("p",{class:"pl-xs pl-muted break-anywhere"},clean(plan.path,300))),
        actions(button("secondary","Cancel",()=>dismiss()),save)],{labelledBy:"export-review-title",onClose:()=>void structuredExport.cancel().catch(report)});
      async function write(){try{await busy(save,"Writing…",()=>structuredExport.confirm());dismiss();toast("Plaintext export saved.");}catch(e){dismiss();report(e);}}
    }catch(e){report(e);}
  }
}
