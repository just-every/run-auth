import { catalog } from '../../auth/catalog/recipes.mjs'
import { SiteFrame } from '../shell/SiteFrame'
import './catalog.css'

export function Catalog() {
  const recipes = catalog()
  const hasVerified = recipes.some(recipe => recipe.verificationStatus === 'Verified')
  return (
    <SiteFrame className="catalog">
      <div className="catalog-intro">
        <h1>App catalog</h1>
        <p>{recipes.length} app recipes. Check supported protocols, vendor plans and when each recipe was last verified.</p>
      </div>
      <ul className="catalog-recipes">
        {recipes.map(recipe => {
          const date = recipe.verifiedAt === null ? null : new Date(recipe.verifiedAt).toISOString().slice(0, 10)
          const expiresAt = recipe.verificationStatus === 'Verified' ? recipe.verificationExpiresAt : undefined
          return (
            <li key={recipe.id} data-catalog-recipe={recipe.id}>
              <h2>{recipe.name}</h2>
              <dl>
                <div><dt>Protocols</dt><dd>{recipe.protocols.join(', ')}</dd></div>
                <div><dt>Required vendor plan</dt><dd>{recipe.edition}</dd></div>
                <div>
                  <dt>Last verified</dt>
                  <dd>
                    <strong data-verification-expires-at={expiresAt}>{recipe.verificationStatus}</strong>
                    {date && <> · <time dateTime={date}>{date}</time></>}
                  </dd>
                </div>
              </dl>
            </li>
          )
        })}
      </ul>
      {hasVerified && <>
        <noscript><p>Verification statuses reflect the date this catalog was built. A recipe is stale more than 90 days after its last verification.</p></noscript>
        <script src="/auth-assets/catalog-status.js" defer />
      </>}
    </SiteFrame>
  )
}
