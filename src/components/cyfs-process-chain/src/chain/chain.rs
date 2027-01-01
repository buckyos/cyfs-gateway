use crate::block::*;
use crate::cmd::COMMAND_PARSER_FACTORY;
use crate::cmd::{EXTERNAL_COMMAND_FACTORY, ExternalCommandFactory, ExternalCommandRef};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct ProcessChain {
    id: String,
    priority: i32,
    blocks: Vec<Block>,
}

impl ProcessChain {
    pub fn new(id: String, priority: i32) -> Self {
        ProcessChain {
            id,
            priority,
            blocks: Vec::new(),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn priority(&self) -> i32 {
        self.priority
    }

    pub fn add_block(&mut self, block: Block) -> Result<(), String> {
        // First check if the block id is unique
        if self.get_block(&block.id).is_some() {
            let msg = format!("Block with id '{}' already exists in the chain", block.id);
            error!("{}", msg);
            return Err(msg);
        }

        self.blocks.push(block);

        Ok(())
    }

    pub fn get_block(&self, id: &str) -> Option<&Block> {
        self.blocks.iter().find(|b| b.id == id)
    }

    pub fn get_block_index(&self, id: &str) -> Option<usize> {
        self.blocks.iter().position(|b| b.id == id)
    }

    pub fn get_blocks(&self) -> &Vec<Block> {
        &self.blocks
    }

    pub async fn link(&mut self, context: &ParserContextRef) -> Result<(), String> {
        self.link_with_paths(context, &mut LinkedVarPaths::default())
    }

    pub(crate) fn link_with_paths(
        &mut self,
        context: &ParserContextRef,
        paths: &mut LinkedVarPaths,
    ) -> Result<(), String> {
        info!("Linking process chain: {}", self.id);
        let linker = BlockCommandLinker::new(context.clone(), COMMAND_PARSER_FACTORY.clone());
        for block in &mut self.blocks {
            linker.link_with_paths(block, paths)?;
        }

        Ok(())
    }
}

pub type ProcessChainRef = Arc<ProcessChain>;

pub struct ParserContext {
    external_commands: ExternalCommandFactory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalCommandScope {
    Auto,
    Local,
    Global,
}

impl ParserContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_external_command_factory(&self) -> &ExternalCommandFactory {
        &self.external_commands
    }

    pub fn register_external_command(
        &self,
        name: &str,
        command: ExternalCommandRef,
    ) -> Result<(), String> {
        self.check_local_name(name)?;
        self.external_commands.register(name, command)
    }

    pub(crate) fn check_local_name(&self, name: &str) -> Result<(), String> {
        // First check if the command already exists in global factory
        // Local commands should not override global commands to avoid confusion
        if EXTERNAL_COMMAND_FACTORY.get_command(name).is_some() {
            let msg = format!("External command '{}' already exists in global", name);
            error!("{}", msg);
            return Err(msg);
        }

        Ok(())
    }

    pub fn get_external_command(&self, name: &str) -> Option<ExternalCommandRef> {
        let (scope, name) = Self::parse_external_command_name(name);

        match scope {
            ExternalCommandScope::Local => {
                return self.external_commands.get_command(name);
            }
            ExternalCommandScope::Global => {
                return EXTERNAL_COMMAND_FACTORY.get_command(name);
            }
            ExternalCommandScope::Auto => {}
        }

        // First lookup in local factory in current env
        if let Some(cmd) = self.external_commands.get_command(name) {
            return Some(cmd);
        }

        // If not found, check the global factory
        EXTERNAL_COMMAND_FACTORY.get_command(name)
    }

    pub fn get_external_command_list(&self) -> Vec<String> {
        self.external_commands.get_command_list()
    }

    fn parse_external_command_name(name: &str) -> (ExternalCommandScope, &str) {
        if let Some(rest) = name.strip_prefix("local::") {
            return (ExternalCommandScope::Local, rest);
        }

        if let Some(rest) = name.strip_prefix("global::") {
            return (ExternalCommandScope::Global, rest);
        }

        (ExternalCommandScope::Auto, name)
    }
}

impl Default for ParserContext {
    fn default() -> Self {
        Self {
            external_commands: ExternalCommandFactory::new(),
        }
    }
}

pub type ParserContextRef = Arc<ParserContext>;
