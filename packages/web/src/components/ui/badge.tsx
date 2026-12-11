import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '../../lib/utils';

const badgeVariants = cva(
  'inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium tabular-mono uppercase tracking-wider',
  {
    variants: {
      variant: {
        critical: 'border-red-500/30 bg-red-500/10 text-red-400',
        high: 'border-orange-500/30 bg-orange-500/10 text-orange-400',
        medium: 'border-amber-500/30 bg-amber-500/10 text-amber-400',
        safe: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400',
        neutral: 'border-zinc-800 bg-zinc-900 text-zinc-300',
      },
    },
    defaultVariants: {
      variant: 'neutral',
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export { Badge, badgeVariants };
