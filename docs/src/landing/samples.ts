export const samples = [
	{
		id: 'thread',
		label: 'A thread',
		note: `THREAD START
I saved book highlights for ten years and never reread one. In March I moved them all into Obsidian.
![[bookshelf.png]]

---
One note per book. Each quote links to the chapter it came from.

---
Last week I needed a line about habits for a talk. I found it in ten seconds.

THREAD END`,
	},
	{
		id: 'long',
		label: 'Long text',
		note: `I've kept a reading notebook since 2014, and most of it was useless. I copied out lines because they sounded good, then never looked at them again. The change that helped was small. Under every quote I now write one sentence on why I kept it. If I can't think of one, the quote goes. What's left is worth searching, because the words are mine and I remember them. My template: https://example.com/notes/how-i-keep-a-reading-notebook 📚`,
	},
	{
		id: 'mistake',
		label: 'A mistake',
		note: `THREAD START
One note per book. Each quote links to the chapter it came from.

---
Last week I needed a line about habits for a talk. I found it in ten seconds.

THREAD FINISH`,
	},
];

/** NoteTweet account names, and how each one looks on X. The handles are too long to exist. */
export const accounts: Record<string, { name: string; handle: string }> = {
	Personal: { name: 'Noor', handle: '@noor_reads_books' },
	'Book club': { name: 'Tuesday Book Club', handle: '@tuesday_book_club' },
};
