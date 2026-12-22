(() => {
 const button=document.querySelector('.language');if(!button)return;
 const items=[...document.querySelectorAll('[data-en]')];
 for(const el of items)el.dataset.pl=el.textContent;
 let language='pl';try{language=localStorage.getItem('alleosterix-language')==='en'?'en':'pl';}catch{}
 const update=()=>{document.documentElement.lang=language;for(const el of items)el.textContent=el.dataset[language];button.textContent=language==='pl'?'EN':'PL';button.setAttribute('aria-label',language==='pl'?'Switch to English':'Przełącz na polski');try{localStorage.setItem('alleosterix-language',language)}catch{}};
 button.addEventListener('click',()=>{language=language==='pl'?'en':'pl';update()});update();
})();
