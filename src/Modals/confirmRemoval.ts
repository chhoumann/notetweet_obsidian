import { type App, ConfirmationModal } from "obsidian";

export function confirmRemoval(
	app: App,
	title: string,
	action: string,
	onConfirm: () => Promise<void>,
): void {
	new ConfirmationModal(app)
		.setTitle(title)
		.addButton((button) => button.setButtonText(action).setDestructive().onClick(onConfirm))
		.addCancelButton()
		.open();
}
