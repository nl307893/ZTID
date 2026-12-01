interface DateProps {
  date: string;
};

export function DateTime({ date }: DateProps) {
  const d = new Date(date);
  return (<time dateTime={d.toISOString()}>{d.toLocaleString()}</time>);
}
