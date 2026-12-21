use crate::context::SproutContext;
use alloc::rc::Rc;
use anyhow::Result;
use log::info;
use philia093_config::actions::print::PrintConfiguration;

/// Executes the print action with the specified `configuration` inside the provided `context`.
pub fn print(context: Rc<SproutContext>, configuration: &PrintConfiguration) -> Result<()> {
    info!("{}", context.stamp(&configuration.text));
    Ok(())
}
