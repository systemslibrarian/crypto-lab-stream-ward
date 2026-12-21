import './styles.css'
import { mountStreamWardChallenge } from './student-challenge.js'
import { initMemoryExhibit } from './ui/memory-exhibit.js'
import { initStreamExhibit } from './ui/stream-exhibit.js'

initMemoryExhibit()
initStreamExhibit()

const challenge = document.getElementById('challenge')
if (challenge) {
  mountStreamWardChallenge(challenge)

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`)
    challenge.scrollIntoView({ block: 'start' })
  }
  openOldLinks()
  window.addEventListener('hashchange', openOldLinks)
}
