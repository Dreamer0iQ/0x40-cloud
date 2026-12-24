import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import DropBoxModal from '../DropBoxModal';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

vi.mock('../../../contexts/useToast', () => ({
    useToast: () => ({ addToast: vi.fn() }),
}));

describe('DropBoxModal', () => {
    afterEach(() => {
        cleanup();
        vi.clearAllMocks();
    });

    it('uses accurate "Default (1000)" placeholder for Max Files (optional) and passes axe', async () => {
        const { container } = render(
            <main>
                <DropBoxModal isOpen={true} onClose={vi.fn()} defaultFolderPath="/inbox" />
            </main>
        );

        const maxFilesInput = screen.getByLabelText('Max Files (optional)');
        expect(maxFilesInput).toHaveAttribute('placeholder', 'Default (1000)');
        expect(maxFilesInput).not.toHaveAttribute('placeholder', 'Unlimited');

        await expectNoAxeViolations(container);
    });
});
