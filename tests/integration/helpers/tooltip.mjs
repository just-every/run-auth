import assert from 'node:assert/strict';
import {expect} from '@playwright/test';

export async function expectDelayedHover(page,control,minimumDelay=150,advanceClock=false) {
 const tooltip=page.getByRole('tooltip');
 await control.scrollIntoViewIfNeeded();
 await page.mouse.move(0,0);
 await control.blur();
 await page.keyboard.press('Escape');
 await expect(tooltip).toBeHidden();
 await control.evaluate(element=>{
  const tip=document.querySelector('[role=tooltip]');
  delete element.dataset.observedTooltipDelay;
  element.addEventListener('mouseenter',()=>{
   const entered=performance.now();
   if(!tip.hidden){
    element.dataset.observedTooltipDelay='0';
    return;
   }
   const observer=new MutationObserver(()=>{
    if(tip.hidden)return;
    element.dataset.observedTooltipDelay=String(performance.now()-entered);
    observer.disconnect();
   });
   observer.observe(tip,{attributes:true,attributeFilter:['hidden']});
  },{capture:true,once:true});
 });
 await control.hover();
 if(advanceClock)await page.clock.runFor(300);
 await expect(tooltip).toBeVisible();
 await expect(control).toHaveAttribute('aria-describedby',await tooltip.getAttribute('id'));
 const delay=Number(await control.getAttribute('data-observed-tooltip-delay'));
 assert.ok(delay>=minimumDelay,`hover delays the tooltip after pointer entry (observed ${delay} ms)`);
}
