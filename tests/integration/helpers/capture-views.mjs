import {expect} from '@playwright/test';
import assert from 'node:assert/strict';
// Keep the original page in the capture flow: preparation may open controls
// that the journey uses after its screenshots have finished.
export async function captureViews({page,views,errors,prepare=async()=>{},capture}) {
 const onError=error=>errors.push(error.message);
 page.on('pageerror',onError);
 try {
  // Keep the capture target foregrounded: opening a sibling page leaves this
  // one in the background, where Chromium can stall full-page screenshots.
  // Exercise every size and theme on the same real page, in sequence.
  await page.bringToFront();
  await page.reload();
  for(const [width,theme] of views) {
   await page.setViewportSize({width,height:1000});
   await page.emulateMedia({colorScheme:theme});
   // Let media-query theme changes and their finite transitions finish before
   // accessibility or screenshots inspect the new colors.
   await page.evaluate(async()=>{
    await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
    document.body.getBoundingClientRect();
    await Promise.all(document.getAnimations().filter(animation=>animation.effect?.getTiming().iterations!==Infinity).map(animation=>animation.finished.catch(()=>{})));
   });
   await prepare(page);
   await capture(page,width,theme);
  }
 } finally {
  page.off('pageerror',onError);
  await page.setViewportSize({width:1440,height:1000});
  await page.emulateMedia({colorScheme:'light'});
 }
}

export async function checkTooltips(target) {
 // These journeys drive several tabs and resize between checks. Measure
 // pointer entry on the active page after fonts and layout have settled.
 await target.bringToFront();
 await target.evaluate(async()=>{
  await document.fonts.ready;
  document.body.getBoundingClientRect();
  await Promise.all(document.getAnimations().filter(animation=>animation.effect?.getTiming().iterations!==Infinity).map(animation=>animation.finished.catch(()=>{})));
 });
 const tip=target.locator('#auth-tooltip');
 await tip.waitFor({state:'attached'});
 for(const control of await target.locator('[data-tooltip]:visible').all()) {
  await control.scrollIntoViewIfNeeded();
  await target.mouse.move(0,0);
  await control.blur();
  await target.keyboard.press('Escape');
  await expect(tip).toBeHidden();
  await control.evaluate(el=>{
   const tooltip=document.getElementById('auth-tooltip');
   delete el.dataset.hoverDelay;
   let enteredAt;
   el.addEventListener('mouseenter',()=>{enteredAt=performance.now();},{once:true});
   const observer=new MutationObserver(()=>{
    if(tooltip.hidden)return;
    el.dataset.hoverDelay=String(performance.now()-enteredAt);
    observer.disconnect();
   });
   observer.observe(tooltip,{attributes:true,attributeFilter:['hidden']});
  });
  await control.hover();
  await expect(target.getByRole('tooltip')).toHaveText(await control.getAttribute('data-tooltip'));
  assert.ok(Number(await control.getAttribute('data-hover-delay'))>=250,'tooltip waits about 300 ms after pointer entry');
  await target.mouse.move(0,0);
  await control.focus();
  await expect(target.getByRole('tooltip')).toBeVisible();
  await target.keyboard.press('Escape');
  await expect(tip).toBeHidden();
  await control.blur();
 }
}
