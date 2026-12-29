const sections = [...document.querySelectorAll('.settings-page')];
const links = [...document.querySelectorAll('.settings-nav a')];

function showSection() {
  const requested = location.hash.slice(1).split('?')[0];
  const selected = sections.some(section => section.id === requested) ? requested : 'site-profiles';
  for (const section of sections) section.hidden = section.id !== selected;
  for (const link of links) {
    if (link.hash === `#${selected}`) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
}

window.addEventListener('hashchange', showSection);
showSection();
