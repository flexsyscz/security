<?php declare(strict_types=1);

namespace Flexsyscz\Security\Authorizator\Attributes;

use Attribute;
use BackedEnum;


/**
 * Privileges required for a presenter, an action, a signal handler or a component factory.
 * Access is granted when the user is allowed at least one of them.
 */
#[Attribute(Attribute::TARGET_CLASS | Attribute::TARGET_METHOD | Attribute::IS_REPEATABLE)]
class RequiredPermission
{
	/** @var list<string> */
	public readonly array $privileges;


	public function __construct(string|BackedEnum ...$privileges)
	{
		$this->privileges = array_values(array_map(
			static fn(string|BackedEnum $privilege): string => $privilege instanceof BackedEnum ? (string) $privilege->value : $privilege,
			$privileges,
		));
	}
}
